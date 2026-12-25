package dialog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Approvals can be signed, in the format of "ssh-keygen -Y sign". The signature
// follows the JSON in the same file, so that both are replaced in one step.
//
// Whoever can change the approvals could also change a key next to them. So the
// key they are checked against lies where only an administrator can write. If
// there is one, approvals without its signature do not count.

const (
	Namespace = "agentguard-approvals"
	KeyDir    = "/etc/agentguard"

	marker    = "-----BEGIN SSH SIGNATURE-----\n"
	plainKey  = "ssh-ed25519"
	deviceKey = "sk-ssh-ed25519@openssh.com" // on a security key
)

// ErrSignature means that somebody else may have changed the approvals.
var ErrSignature = errors.New("the approvals are not signed with your key, so somebody else may have changed them. If you do not know why, remove the file and approve everything again")

// KeyFile is where the key of the current user is trusted.
func KeyFile() string { return filepath.Join(KeyDir, fmt.Sprintf("%d.pub", os.Getuid())) }

// TrustedKey returns the key that approvals have to be signed with, or nil if
// the user did not set this up. Tests replace it.
var TrustedKey = func() ([]byte, error) { return readKey(KeyFile(), 0) }

func readKey(file string, owner int) ([]byte, error) {
	if _, err := os.Lstat(file); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	real, err := filepath.EvalSymlinks(file) // /etc is a link on macOS
	if err != nil {
		return nil, err
	}
	if p, err := OnlyWritableBy(real, owner); err != nil {
		return nil, err
	} else if p != "" {
		return nil, fmt.Errorf("%s can be changed by others than an administrator, so the key in %s cannot be trusted", p, file)
	}
	b, err := os.ReadFile(real)
	if err != nil {
		return nil, err
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return nil, fmt.Errorf("%s holds no key", file)
	}
	key, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return nil, fmt.Errorf("%s holds no key", file)
	}
	if _, _, err := parseKey(key); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return key, nil
}

// KeyLine is a key as OpenSSH writes it into a file.
func KeyLine(key []byte) string {
	r := wire(key)
	return string(r.next()) + " " + base64.StdEncoding.EncodeToString(key)
}

// wire reads the strings that SSH formats consist of. After anything odd, all
// that follows is nil.
type wire []byte

func (w *wire) next() []byte {
	b := *w
	if len(b) < 4 {
		*w = nil
		return nil
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		*w = nil
		return nil
	}
	*w = b[4+n:]
	return b[4 : 4+n]
}

func field(b []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) }

// parseKey returns the public key, and for a security key its application.
func parseKey(b []byte) (key ed25519.PublicKey, application []byte, err error) {
	r := wire(b)
	kind := string(r.next())
	key = r.next()
	if kind == deviceKey {
		application = r.next()
	}
	if kind != plainKey && kind != deviceKey {
		return nil, nil, errors.New("only keys of the types ed25519 and ed25519-sk are supported")
	}
	if len(key) != ed25519.PublicKeySize || len(r) > 0 || kind == deviceKey && len(application) == 0 {
		return nil, nil, errors.New("the key is damaged")
	}
	return key, application, nil
}

// Signer returns the key that made a signature, if that is valid.
func Signer(message, armored []byte) ([]byte, error) {
	bad := errors.New("the signature is not valid")
	p, rest := pem.Decode(armored)
	if p == nil || p.Type != "SSH SIGNATURE" || len(p.Headers) > 0 || len(bytes.TrimSpace(rest)) > 0 {
		return nil, bad
	}
	r, ok := bytes.CutPrefix(p.Bytes, []byte("SSHSIG\x00\x00\x00\x01"))
	if !ok {
		return nil, bad
	}
	w := wire(r)
	key, namespace, reserved, hash, sig := w.next(), w.next(), w.next(), w.next(), wire(w.next())
	if len(w) > 0 || string(namespace) != Namespace || len(reserved) > 0 {
		return nil, bad
	}
	var sum []byte
	switch string(hash) {
	case "sha256":
		s := sha256.Sum256(message)
		sum = s[:]
	case "sha512":
		s := sha512.Sum512(message)
		sum = s[:]
	default:
		return nil, bad
	}
	signed := bytes.Join([][]byte{[]byte("SSHSIG"), field(namespace), field(nil), field(hash), field(sum)}, nil)
	public, application, err := parseKey(key)
	if err != nil {
		return nil, err
	}
	kr := wire(key)
	kind, signature := sig.next(), sig.next()
	if !bytes.Equal(kind, kr.next()) {
		return nil, bad
	}
	if application != nil {
		// What is left are flags and a counter. Bit 1: somebody touched it.
		if len(sig) != 5 || sig[0]&1 == 0 {
			return nil, bad
		}
		a, m := sha256.Sum256(application), sha256.Sum256(signed)
		signed = bytes.Join([][]byte{a[:], sig, m[:]}, nil)
	} else if len(sig) > 0 {
		return nil, bad
	}
	if !ed25519.Verify(public, signed, signature) {
		return nil, bad
	}
	return key, nil
}

// split separates the approvals from their signature.
func split(b []byte) (message, signature []byte) {
	if i := bytes.LastIndex(b, []byte("\n"+marker)); i >= 0 {
		return b[:i+1], b[i+1:]
	}
	return b, nil
}

// checkSignature returns the approvals without the signature.
func checkSignature(r io.Reader) ([]byte, error) {
	const most = 64<<20 + 1<<16
	b, err := io.ReadAll(io.LimitReader(r, most+1))
	if err != nil {
		return nil, err
	}
	if len(b) > most {
		return nil, errors.New("the file with the approvals is too large")
	}
	message, signature := split(b)
	want, err := TrustedKey()
	if err != nil || want == nil {
		return message, err
	}
	key, err := Signer(message, signature)
	if err != nil || !bytes.Equal(key, want) {
		return nil, ErrSignature
	}
	return message, nil
}
