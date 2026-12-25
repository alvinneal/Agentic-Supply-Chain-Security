//go:build unix

package dialog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

func sign(k ed25519.PrivateKey, namespace string, m []byte, flags byte, device bool) (key, armored []byte) {
	h := sha512.Sum512(m)
	signed := bytes.Join([][]byte{[]byte("SSHSIG"), field([]byte(namespace)), field(nil), field([]byte("sha512")), field(h[:])}, nil)
	kind, app, tail := []byte(plainKey), []byte(nil), []byte(nil)
	if device {
		a, m := sha256.Sum256([]byte("ssh:")), sha256.Sum256(signed)
		kind, app, tail = []byte(deviceKey), field([]byte("ssh:")), []byte{flags, 0, 0, 0, 9}
		signed = bytes.Join([][]byte{a[:], tail, m[:]}, nil)
	}
	key = bytes.Join([][]byte{field(kind), field(k.Public().(ed25519.PublicKey)), app}, nil)
	sig := bytes.Join([][]byte{field(kind), field(ed25519.Sign(k, signed)), tail}, nil)
	return key, pem.EncodeToMemory(&pem.Block{Type: "SSH SIGNATURE", Bytes: bytes.Join([][]byte{[]byte("SSHSIG\x00\x00\x00\x01"),
		field(key), field([]byte(namespace)), field(nil), field([]byte("sha512")), field(sig)}, nil)})
}

func TestSigner(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(nil)
	m := []byte("{}\n")
	for _, device := range []bool{false, true} {
		key, sig := sign(k, Namespace, m, 1, device)
		if got, err := Signer(m, sig); err != nil || !bytes.Equal(got, key) {
			t.Fatal(device, err)
		}
		if _, err := Signer([]byte("{ }\n"), sig); err == nil {
			t.Error("another text")
		}
		if _, other := sign(k, "file", m, 1, device); other != nil {
			if _, err := Signer(m, other); err == nil {
				t.Error("signed for another purpose")
			}
		}
		// No change of the signature may count, or crash.
		p, _ := pem.Decode(sig)
		for i := range p.Bytes {
			b := bytes.Clone(p.Bytes)
			b[i] ^= 1
			if got, err := Signer(m, pem.EncodeToMemory(&pem.Block{Type: p.Type, Bytes: b})); err == nil && bytes.Equal(got, key) {
				t.Errorf("byte %d changed", i)
			}
			if _, err := Signer(m, pem.EncodeToMemory(&pem.Block{Type: p.Type, Bytes: p.Bytes[:i]})); err == nil {
				t.Errorf("cut at %d", i)
			}
		}
	}
	if _, sig := sign(k, Namespace, m, 0, true); sig != nil {
		if _, err := Signer(m, sig); err == nil {
			t.Error("nobody touched the security key")
		}
	}

	// The real program makes the same format.
	keygen := "/usr/bin/ssh-keygen"
	if _, err := os.Stat(keygen); err != nil {
		t.Skip("no ssh-keygen here")
	}
	f := filepath.Join(t.TempDir(), "k")
	if b, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", f).CombinedOutput(); err != nil {
		t.Fatal(string(b))
	}
	c := exec.Command(keygen, "-Y", "sign", "-n", Namespace, "-f", f)
	c.Stdin = bytes.NewReader(m)
	sig, err := c.Output()
	if err != nil {
		t.Fatal(err)
	}
	key, err := Signer(m, sig)
	pub, _ := os.ReadFile(f + ".pub")
	if err != nil || !strings.HasPrefix(string(pub), KeyLine(key)+" ") {
		t.Error(err, string(pub))
	}
}

func TestReadSigned(t *testing.T) {
	old := TrustedKey
	defer func() { TrustedKey = old }()
	_, k, _ := ed25519.GenerateKey(nil)
	_, evil, _ := ed25519.GenerateKey(nil)
	name := filepath.Join(t.TempDir(), "approvals.json")
	put := func(l ...[]byte) {
		if err := os.WriteFile(name, bytes.Join(l, nil), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var b bytes.Buffer
	sbom.NewApprovals().Write(&b)
	m := b.Bytes()
	key, sig := sign(k, Namespace, m, 0, false)
	_, forged := sign(evil, Namespace, m, 0, false)
	put(m, sig)
	if _, err := Read(name); err != nil {
		t.Error("signed, but not set up:", err)
	}
	TrustedKey = func() ([]byte, error) { return key, nil }
	if _, err := Read(name); err != nil {
		t.Error(err)
	}
	for what, l := range map[string][][]byte{
		"not signed": {m}, "another key": {m, forged}, "changed": {bytes.Replace(m, []byte("{}"), []byte(`{ }`), 1), sig},
		"two": {m, forged, sig}, "two, the other way": {m, sig, forged}, "text behind it": {m, sig, []byte("x")}, "nothing": {}, "only a signature": {sig},
	} {
		if put(l...); what != "" {
			if _, err := Read(name); !errors.Is(err, ErrSignature) {
				t.Errorf("%s: %v", what, err)
			}
		}
	}
	TrustedKey = func() ([]byte, error) { return nil, errors.New("cannot tell") }
	put(m, sig)
	if _, err := Read(name); err == nil {
		t.Error("goes on although the key cannot be read")
	}
}

func TestReadKey(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(nil)
	key, _ := sign(k, Namespace, nil, 0, false)
	real, _ := filepath.EvalSymlinks(t.TempDir())
	dir := filepath.Join(real, "etc")
	file := filepath.Join(dir, "1.pub")
	os.Mkdir(dir, 0o755)
	me := os.Getuid()
	if got, err := readKey(file, me); got != nil || err != nil {
		t.Error(got, err)
	}
	os.WriteFile(file, []byte(KeyLine(key)+" me\n"), 0o644)
	if got, err := readKey(file, me); err != nil || !bytes.Equal(got, key) {
		t.Error(err)
	}
	if me != 0 {
		if _, err := readKey(file, 0); err == nil {
			t.Error("a file of the user is trusted")
		}
	}
	os.Chmod(dir, 0o777)
	if _, err := readKey(file, me); err == nil {
		t.Error("everybody can replace it")
	}
	os.Chmod(dir, 0o755)
	os.Chmod(file, 0o666)
	if _, err := readKey(file, me); err == nil {
		t.Error("everybody can write it")
	}
	os.Chmod(file, 0o644)
	for _, s := range []string{"", "ssh-ed25519", "ssh-ed25519 !", "ssh-ed25519 AAAA", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAAQM="} {
		os.WriteFile(file, []byte(s), 0o644)
		if got, err := readKey(file, me); err == nil {
			t.Errorf("%q: %v", s, got)
		}
	}
	os.Remove(file)
	os.Symlink("nowhere", file)
	if _, err := readKey(file, me); err == nil {
		t.Error("a link to nothing counts as not set up")
	}
}
