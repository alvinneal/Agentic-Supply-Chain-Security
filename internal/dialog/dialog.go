// Package dialog keeps the approvals file and asks the user to confirm.
package dialog

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

// OpenTerminal is where approvals are confirmed: not standard input, so that a
// program, such as an agent, cannot simply pipe a "yes" into this one.
var OpenTerminal = func() (io.ReadWriteCloser, error) {
	return os.OpenFile("/dev/tty", os.O_RDWR, 0)
}

// Read returns the approvals in a file, or none if it does not exist.
func Read(name string) (*sbom.Approvals, error) {
	f, err := os.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return sbom.NewApprovals(), nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s can be changed by other users; approvals in it cannot be trusted", name)
	}
	b, err := checkSignature(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return sbom.ReadApprovals(bytes.NewReader(b))
}

// Save replaces the file in one step.
func Save(name string, b []byte) error {
	dir := filepath.Dir(name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".approvals-*") // readable by the user only
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // nothing is left of it after the rename
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), name)
}

// ShowStatus prints one server or add-on.
func ShowStatus(out io.Writer, s sbom.Status, all bool) {
	state := strings.ToUpper(s.State)
	if len(s.Malware) > 0 {
		state = "MALWARE " + strings.Join(s.Malware, ", ") + ","
	}
	by := ""
	if len(s.Agents) > 0 {
		by = ", used by " + strings.Join(s.Agents, ", ")
	}
	fmt.Fprintf(out, "%s %s (%s%s)\n", Clean(state), Clean(s.Name), Clean(s.Kind), Clean(by))
	const most = 15
	lines := append(s.Changes[:len(s.Changes):len(s.Changes)], s.Findings...)
	for i, c := range lines {
		if i == most && !all {
			fmt.Fprintf(out, "  ... and %d more; --packages shows them\n", len(lines)-most)
			break
		}
		fmt.Fprintln(out, "  "+Clean(c))
	}
	for _, u := range s.Unsure {
		fmt.Fprintln(out, "  note: "+Clean(u))
	}
}

// Clean keeps text from packages and configs from controlling the terminal.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}

// Path is where approvals are kept. config is $XDG_CONFIG_HOME.
func Path(config, home string) string {
	if config == "" {
		config = filepath.Join(home, ".config")
	}
	return filepath.Join(config, "agentsbom", "approvals.json")
}

// Confirm shows something in the terminal and asks for a "yes" there.
func Confirm(question string, show func(io.Writer)) error {
	tty, err := OpenTerminal()
	if err != nil {
		return errors.New("this needs a terminal, so that a person confirms it")
	}
	defer tty.Close()
	// Everything the user decides on goes to the terminal itself: whoever
	// started this program may have hidden its normal output.
	show(tty)
	fmt.Fprintf(tty, "\n%s Type yes: ", Clean(question))
	answer, _ := bufio.NewReader(io.LimitReader(tty, 100)).ReadString('\n')
	if strings.TrimSpace(answer) != "yes" {
		return errors.New("not confirmed, so nothing was changed")
	}
	return nil
}
