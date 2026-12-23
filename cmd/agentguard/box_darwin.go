package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

const (
	boxed       = "__box"
	sandboxExec = "/usr/bin/sandbox-exec"

	// The sandbox of macOS has no rule that prevents this one.
	boxGap = "see the arguments and environment variables of your other programs, which can hold keys (macOS cannot prevent it)"
)

func enterBox() error { return errors.New("only agentguard itself uses this") }

// startBox uses the sandbox of macOS. Apple calls sandbox-exec deprecated, but
// has no other way for a program that is not an app, and its own tools use it.
func startBox(b *box) (*os.Process, error) {
	if err := os.Chdir(b.Cwd); err != nil {
		return nil, err
	}
	p, err := os.StartProcess(sandboxExec, append([]string{"sandbox-exec", "-p", profile(b)}, b.Argv...), &os.ProcAttr{
		Env:   b.Env,
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
		Sys:   &syscall.SysProcAttr{Setpgid: true},
	})
	if err != nil {
		return nil, errors.New("the sandbox cannot be set up, so nothing was started")
	}
	return p, nil
}

func quote(p string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(p) + `"`
}

// profile allows what is listed and nothing else.
func profile(b *box) string {
	var s strings.Builder
	list := func(rule, kind string, paths []string) {
		if len(paths) == 0 {
			return
		}
		s.WriteString("(allow " + rule)
		for _, p := range paths {
			s.WriteString(" (" + kind + " " + quote(p) + ")")
		}
		s.WriteString(")\n")
	}
	s.WriteString(`(version 1)
(deny default)
(allow process-fork)
(allow process-info* (target same-sandbox))
(allow signal (target same-sandbox))
(allow sysctl-read)
(deny syscall-unix (syscall-number SYS_setsid SYS_setpgid))
(allow ipc-posix-sem)
(allow mach-lookup (global-name "com.apple.system.opendirectoryd.libinfo") (global-name "com.apple.system.logger") (global-name "com.apple.system.notification_center"))
`)
	system := []string{"/usr", "/bin", "/sbin", "/System", "/Library", "/opt", "/private/etc", "/private/var/db/dyld", "/private/var/db/timezone", "/private/var/select"}
	read := append(slices.Clone(system), b.Read...)
	list("file-read* process-exec* file-map-executable", "subpath", read)
	list("file-read* file-write*", "subpath", b.Write) // it cannot start what it wrote
	devices := []string{"/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"}
	list("file-read* file-write-data file-ioctl", "literal", devices)
	list("file-read*", "literal", []string{"/"})
	// Programs look at every folder on the way to a file. That shows no names.
	above := []string{"/tmp", "/var", "/etc", "/dev", b.Cwd}
	for _, p := range slices.Concat(read, b.Write, []string{b.Cwd}) {
		for d := filepath.Dir(p); d != "/"; d = filepath.Dir(d) {
			above = append(above, d)
		}
	}
	slices.Sort(above)
	list("file-read-metadata", "literal", slices.Compact(above))
	if b.Net {
		s.WriteString(`(allow system-socket)
(allow network-outbound (remote ip "*:*") (literal "/private/var/run/mDNSResponder"))
(allow network-inbound network-bind (local ip "*:*"))
(allow mach-lookup (global-name "com.apple.SystemConfiguration.configd") (global-name "com.apple.SystemConfiguration.DNSConfiguration") (global-name "com.apple.trustd") (global-name "com.apple.trustd.agent"))
`)
	}
	return s.String()
}
