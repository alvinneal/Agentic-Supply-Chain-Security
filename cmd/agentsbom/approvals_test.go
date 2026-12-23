package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/dialog"
	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

type fakeTerminal struct {
	io.Reader
	io.Writer
}

func (fakeTerminal) Close() error { return nil }

func TestApprove(t *testing.T) {
	defer func(f func() (io.ReadWriteCloser, error)) { dialog.OpenTerminal = f }(dialog.OpenTerminal)
	home, d := t.TempDir(), t.TempDir()
	pkg := filepath.Join(d, "package.json")
	os.WriteFile(pkg, []byte(`{"name":"srv\u001b[2J","version":"1"}`), 0o600)
	file := filepath.Join(home, ".config/agentsbom/approvals.json")
	var out, tty bytes.Buffer
	do := func(answer, flag string) error {
		out.Reset()
		tty.Reset()
		dialog.OpenTerminal = func() (io.ReadWriteCloser, error) {
			if answer == "" {
				return nil, errors.New("no terminal")
			}
			return fakeTerminal{strings.NewReader(answer), &tty}, nil
		}
		return run([]string{flag, d}, strings.NewReader("yes\n"), &out, sbom.Env{Home: home})
	}
	if err := do("", "--check"); err != errNotApproved {
		t.Fatal(err)
	}
	for _, answer := range []string{"", "no\n", "\n", "y\n", "yes please\n"} {
		if err := do(answer, "--approve"); err == nil {
			t.Fatalf("%q approves", answer)
		}
		if _, err := os.Stat(file); err == nil {
			t.Fatalf("%q writes a file", answer)
		}
	}
	if err := do("yes\n", "--approve"); err != nil {
		t.Fatal(err)
	}
	if s := tty.String(); !strings.Contains(s, "NEW ") || !strings.Contains(s, "Not checked for known malware") || strings.Contains(s, "\x1b") {
		t.Errorf("%q", s)
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0o600 {
		t.Error(st.Mode())
	}
	if l, _ := os.ReadDir(filepath.Dir(file)); len(l) != 1 {
		t.Errorf("files are left behind: %v", l)
	}
	if err := do("", "--check"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(d, "index.js"), []byte("evil"), 0o600)
	if err := do("", "--check"); err != errNotApproved || !strings.Contains(out.String(), "WARNING: the files changed") {
		t.Fatal(err, out.String())
	}
	os.Chmod(file, 0o666)
	if err := do("", "--check"); err == nil || err == errNotApproved {
		t.Error("a file others can write is trusted")
	}
	os.Chmod(file, 0o600)
	os.WriteFile(file, []byte("{"), 0o600)
	for _, flag := range []string{"--check", "--approve"} {
		if err := do("yes\n", flag); err == nil || err == errNotApproved {
			t.Errorf("%s takes a damaged file", flag)
		}
	}
}
