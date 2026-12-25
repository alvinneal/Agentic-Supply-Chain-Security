package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/dialog"
	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

// ssh-keygen signs, and asks for the passphrase in the terminal by itself. It is
// always the one of the system: one found through PATH could be a fake.
const keygen = "/usr/bin/ssh-keygen"

// runKeygen gets no way to the SSH agent, which would sign for any program
// without asking. A test replaces it.
var runKeygen = func(home string, in []byte, args ...string) ([]byte, error) {
	if _, err := os.Stat(keygen); err != nil {
		return nil, fmt.Errorf("signing needs %s, which is part of OpenSSH", keygen)
	}
	c := exec.Command(keygen, args...)
	c.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "TERM=" + os.Getenv("TERM")}
	c.Stdin = bytes.NewReader(in)
	if !slices.Contains(args, "-P") { // that is a trial, which is to fail
		c.Stderr = os.Stderr
	}
	return c.Output()
}

func (g *guard) signingKey() string { return filepath.Join(g.config, "signing_key") }

// signed returns what to write into the file with the approvals.
func (g *guard) signed(a *sbom.Approvals) ([]byte, error) {
	var b bytes.Buffer
	if err := a.Write(&b); err != nil {
		return nil, err
	}
	want, err := dialog.TrustedKey()
	if err != nil || want == nil {
		return b.Bytes(), err
	}
	out, key, err := g.sign(b.Bytes())
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(key, want) {
		return nil, fmt.Errorf("%s is not the key that is trusted in %s", g.signingKey(), dialog.KeyFile())
	}
	return out, nil
}

func (g *guard) sign(message []byte) (out, key []byte, err error) {
	sig, err := runKeygen(g.env.Home, message, "-Y", "sign", "-n", dialog.Namespace, "-f", g.signingKey())
	if err != nil {
		return nil, nil, fmt.Errorf("the approvals were not signed, so nothing was approved (%w)", err)
	}
	if key, err = dialog.Signer(message, sig); err != nil {
		return nil, nil, err
	}
	return append(slices.Clone(message), sig...), key, nil
}

// protect signs the approvals for the first time, with a new key or one the
// user has. It counts once an administrator has put the key in its place.
func (g *guard) protect(own string) error {
	if key, err := dialog.TrustedKey(); err != nil {
		return err
	} else if key != nil {
		return fmt.Errorf("the approvals are protected already, with the key in %s", dialog.KeyFile())
	}
	a, err := dialog.Read(g.approvals())
	if err != nil {
		return err
	}
	versions, err := g.allVersions()
	if err != nil {
		return err
	}
	file := g.signingKey()
	if err := os.MkdirAll(g.config, 0o700); err != nil {
		return err
	}
	_, err = os.Lstat(file)
	made := errors.Is(err, fs.ErrNotExist)
	switch {
	case !made && own != "":
		return fmt.Errorf("there is a key already: %s. Remove it to use another one", file)
	case own != "":
		if own, err = filepath.Abs(own); err != nil {
			return err
		}
		if _, err := os.Stat(own); err != nil {
			return err
		}
		if err := os.Symlink(own, file); err != nil {
			return err
		}
	case made:
		fmt.Fprintln(g.out, "Choose a passphrase. You need it each time you approve something.")
		if _, err := runKeygen(g.env.Home, nil, "-q", "-t", "ed25519", "-a", "100", "-C", "agentguard", "-f", file); err != nil {
			return fmt.Errorf("no key was made: %w", err)
		}
	}
	undo := func() {
		if made {
			os.Remove(file)
			if own == "" {
				os.Remove(file + ".pub")
			}
		}
	}
	// Any program of the user could sign with a key that opens by itself.
	if pub, err := runKeygen(g.env.Home, nil, "-y", "-P", "", "-f", file); err == nil && !strings.HasPrefix(string(pub), "sk-") {
		undo()
		return errors.New("the key has no passphrase, so malware could sign with it as well: use one with a passphrase, or on a security key")
	}
	err = dialog.Confirm(fmt.Sprintf("Sign these %d approvals as yours?", len(a.Items)), func(w io.Writer) {
		for _, k := range sortedKeys(a.Items) {
			i := a.Items[k]
			fmt.Fprintf(w, "%s (%s), approved %s\n", dialog.Clean(i.Name), dialog.Clean(i.Kind), i.Approved.Local().Format("2006-01-02 15:04"))
		}
	})
	if err != nil {
		undo()
		return err
	}
	a.Kept = nil
	for _, v := range versions {
		a.Keep(v.sum)
	}
	var b bytes.Buffer
	if err := a.Write(&b); err != nil {
		return err
	}
	out, key, err := g.sign(b.Bytes())
	if err != nil {
		undo()
		return err
	}
	if err := dialog.Save(g.approvals(), out); err != nil {
		return err
	}
	g.log("approvals", "signed", "")
	fmt.Fprintf(g.out, `The approvals are signed. They are protected once this key is where only an
administrator can change it. Run this command, which asks for your password:

  sudo sh -c "umask 022; mkdir -p %s; echo '%s' > %s"

Keep the passphrase safe. Without it, remove that file with sudo and start again.
`, dialog.KeyDir, dialog.KeyLine(key), dialog.KeyFile())
	if exe, err := os.Executable(); err == nil {
		if exe, err = filepath.EvalSymlinks(exe); err == nil {
			if p, err := dialog.OnlyWritableBy(exe, 0); err != nil || p != "" {
				fmt.Fprintf(g.out, `
Malware could also replace agentguard itself, since you can change it without
sudo. To prevent that, install it and use that one:

  sudo install -d /usr/local/libexec/agentguard
  sudo install -m 755 %s /usr/local/libexec/agentguard/agentguard
`, dialog.Clean(exe))
			}
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	var l []string
	for k := range m {
		l = append(l, k)
	}
	slices.Sort(l)
	return l
}
