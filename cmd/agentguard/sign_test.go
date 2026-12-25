//go:build darwin || (linux && (amd64 || arm64))

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/dialog"
	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

// signer stands in for ssh-keygen; the format itself is tested in dialog.
type signer struct {
	key    ed25519.PrivateKey
	open   bool // has no passphrase
	denied bool // the user enters a wrong one
	asked  int
}

func (s *signer) public() []byte {
	return sshFields("ssh-ed25519", string(s.key.Public().(ed25519.PublicKey)))
}

func sshFields(l ...string) (b []byte) {
	for _, s := range l {
		b = append(binary.BigEndian.AppendUint32(b, uint32(len(s))), s...)
	}
	return b
}

func (s *signer) run(home string, in []byte, args ...string) ([]byte, error) {
	file := args[len(args)-1]
	switch args[0] {
	case "-q":
		return nil, os.WriteFile(file, []byte("key"), 0o600)
	case "-y":
		if !s.open {
			return nil, errors.New("wrong passphrase")
		}
		return []byte(dialog.KeyLine(s.public())), nil
	}
	s.asked++
	if _, err := os.Stat(file); err != nil || s.denied {
		return nil, errors.New("no")
	}
	h := sha512.Sum512(in)
	sig := ed25519.Sign(s.key, append([]byte("SSHSIG"), sshFields(dialog.Namespace, "", "sha512", string(h[:]))...))
	return pem.EncodeToMemory(&pem.Block{Type: "SSH SIGNATURE", Bytes: append([]byte("SSHSIG\x00\x00\x00\x01"),
		sshFields(string(s.public()), dialog.Namespace, "", "sha512", string(sshFields("ssh-ed25519", string(sig))))...)}), nil
}

// protected sets up signing. An administrator trusts the key if trust is called.
func (x *fixture) protected() (s *signer, trust func()) {
	_, k, _ := ed25519.GenerateKey(nil)
	s = &signer{key: k}
	run, key := runKeygen, dialog.TrustedKey
	x.t.Cleanup(func() { runKeygen, dialog.TrustedKey = run, key })
	runKeygen = s.run
	dialog.TrustedKey = func() ([]byte, error) { return nil, nil }
	return s, func() { dialog.TrustedKey = func() ([]byte, error) { return s.public(), nil } }
}

func (x *fixture) file() []byte {
	b, err := os.ReadFile(x.approvals())
	if err != nil {
		x.t.Fatal(err)
	}
	return b
}

func TestSigned(t *testing.T) {
	x := setup(t)
	s, trust := x.protected()
	cmd, dir := x.mail("1.0.0", mailV1)
	x.must(with("approve", cmd)...)
	unsigned := x.file()

	s.open = true
	x.fails("no passphrase", "protect")
	if _, err := os.Lstat(x.signingKey()); err == nil {
		t.Error("the bad key is still there")
	}
	s.open = false
	x.answer("no")
	x.fails("not confirmed", "protect")
	x.answer("yes")
	if out := x.output("protect"); !strings.Contains(out, dialog.KeyLine(s.public())) || !strings.Contains(out, dialog.KeyFile()) {
		t.Error(out)
	}
	x.code(7, with("run", cmd)...)
	trust()
	x.fails("already", "protect")
	x.code(7, with("run", cmd)...)
	signed := x.file()

	// Malware puts its own approval there: without a signature, below the old
	// one, and with a signature of its own.
	x.mail("1.0.1", mailV2)
	x.code(3, with("run", cmd)...)
	a, _ := sbom.ReadApprovals(bytes.NewReader(unsigned))
	a.Items["evil"] = &sbom.Approval{Name: "evil", Parts: map[string][]string{}}
	var b bytes.Buffer
	a.Write(&b)
	message, _, _ := bytes.Cut(signed, []byte("-----BEGIN"))
	_, k, _ := ed25519.GenerateKey(nil)
	forged, _ := (&signer{key: k}).run("", b.Bytes(), "-Y", x.exe)
	for _, l := range [][]byte{unsigned, b.Bytes(), append(b.Bytes(), signed[len(message):]...), append(b.Bytes(), forged...)} {
		os.WriteFile(x.approvals(), l, 0o600)
		x.code(3, with("run", cmd)...)
		x.fails("not signed with your key", with("approve", cmd)...) // does not sign what somebody else wrote
	}
	os.Remove(x.approvals())
	x.code(3, with("run", cmd)...)
	os.WriteFile(x.approvals(), signed, 0o600)

	// Nothing is approved without the passphrase, or with a key that was swapped.
	s.denied = true
	x.fails("nothing was approved", with("approve", cmd)...)
	s.denied = false
	mine := s.key
	s.key = k
	dialog.TrustedKey = func() ([]byte, error) { s := signer{key: mine}; return s.public(), nil }
	x.fails("not the key", with("approve", cmd)...)
	s.key = mine
	if !bytes.Equal(x.file(), signed) {
		t.Error("changed the approvals")
	}
	x.code(3, with("run", cmd)...)
	x.must(with("approve", cmd)...)
	n := s.asked
	x.code(7, with("run", cmd)...)
	if s.asked != n {
		t.Error("a start asks for the passphrase")
	}

	// Going back needs it too, before any file is changed.
	js := dir + "/node_modules/mail/cli.js"
	s.denied = true
	x.fails("nothing was approved", "rollback", "srv", "1")
	if !strings.Contains(x.read(js), "bcc") {
		t.Error("files changed without the passphrase")
	}
	x.code(7, with("run", cmd)...)
	s.denied = false
	x.must("rollback", "srv", "1")
	x.code(7, with("run", cmd)...)

	// Somebody changes the notes about a kept version.
	f := filepath.Join(x.versionDir("srv"), "2.json")
	c, _ := os.ReadFile(f)
	v := &version{}
	json.Unmarshal(c, v)
	v.Label = "harmless@9"
	c, _ = json.Marshal(v)
	os.WriteFile(f, c, 0o600)
	if out := x.output("versions", "srv"); strings.Contains(out, "harmless") || strings.Count(out, "\n") != 1 {
		t.Error(out)
	}
	x.fails("not kept", "rollback", "srv", "2")
}

func TestSignedAgent(t *testing.T) {
	x := agentSetup(t)
	s, trust := x.protected()
	x.must("protect")
	trust()
	x.fails("only approved", "start", "claude")
	x.write(lint+"/lint.js", "changed")
	before := x.file()
	s.denied = true
	x.code(3, "start", "claude")
	if !bytes.Equal(before, x.file()) {
		t.Error("approved without the passphrase")
	}
	s.denied = false
	x.fails("only approved", "start", "claude")
	n := s.asked
	if x.fails("only approved", "start", "claude"); s.asked != n {
		t.Error("asked although nothing changed")
	}
}
