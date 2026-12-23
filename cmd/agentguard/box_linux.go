//go:build amd64 || arm64

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// The sandbox is made of two parts of the kernel that need no root and no
// other program: Landlock limits files, seccomp limits system calls. Both
// apply to the server and everything it starts, and cannot be taken off.

const (
	boxed  = "__box"
	boxGap = ""
)

// startBox starts this program again, which then locks itself in and becomes
// the server. Only a new process can do that: Landlock covers one thread.
func startBox(b *box) (*os.Process, error) {
	if v := landlockABI(); v < 3 {
		return nil, errors.New("the sandbox needs Linux 6.2 or later with Landlock, so nothing was started")
	}
	spec, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer w.Close()
	runtime.LockOSThread() // Pdeathsig is tied to this thread
	p, err := os.StartProcess("/proc/self/exe", []string{"agentguard", boxed}, &os.ProcAttr{
		Env:   []string{},
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr, r},
		Sys:   &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL},
	})
	r.Close()
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(spec); err != nil {
		p.Kill()
		return nil, err
	}
	return p, nil
}

func enterBox() error {
	runtime.LockOSThread()
	f := os.NewFile(3, "spec")
	b := &box{}
	if err := json.NewDecoder(f).Decode(b); err != nil || len(b.Argv) == 0 {
		return errors.New("only agentguard itself uses this")
	}
	f.Close()
	if err := syscall.Chdir(b.Cwd); err != nil {
		return fmt.Errorf("the working directory: %w", err)
	}
	const prSetNoNewPrivs = 38
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); e != 0 {
		return fmt.Errorf("the sandbox cannot be set up: %w", e)
	}
	if err := limitFiles(b); err != nil {
		return fmt.Errorf("the sandbox cannot be set up: %w", err)
	}
	if err := limitCalls(b.Net); err != nil {
		return fmt.Errorf("the sandbox cannot be set up: %w", err)
	}
	return fmt.Errorf("%s: %w", b.Argv[0], syscall.Exec(b.Argv[0], b.Argv, b.Env))
}

// ---- files: Landlock ----

const (
	llCreate, llAdd, llRestrict = 444, 445, 446

	fsExecute, fsWrite, fsRead, fsReadDir = 1 << 0, 1 << 1, 1 << 2, 1 << 3
	fsTruncate, fsIoctl                   = 1 << 14, 1 << 15
	fsAll                                 = 1<<15 - 1 // up to version 3

	readable = fsExecute | fsRead | fsReadDir
	onFiles  = fsExecute | fsWrite | fsRead | fsTruncate | fsIoctl
)

func landlockABI() int {
	v, _, e := syscall.RawSyscall(llCreate, 0, 0, 1)
	if e != 0 {
		return 0
	}
	return int(v)
}

func limitFiles(b *box) error {
	abi := landlockABI()
	if abi < 3 {
		return errors.New("Landlock is missing")
	}
	attr := struct{ fs, net, scoped uint64 }{fs: fsAll}
	size := unsafe.Sizeof(attr.fs)
	if abi >= 5 {
		attr.fs |= fsIoctl
	}
	if abi >= 6 { // no signals to, and no hidden sockets of, other programs
		attr.scoped, size = 1<<0|1<<1, unsafe.Sizeof(attr)
	}
	fd, _, e := syscall.RawSyscall(llCreate, uintptr(unsafe.Pointer(&attr)), size, 0)
	if e != 0 {
		return e
	}
	// must: a missing rule only makes the box tighter, but the server would
	// fail in a way nobody understands.
	allow := func(p string, rights uint64, must bool) error {
		const oPath = 0x200000
		f, err := syscall.Open(p, oPath|syscall.O_CLOEXEC, 0)
		if err != nil {
			if must {
				return fmt.Errorf("%s: %w", p, err)
			}
			return nil
		}
		defer syscall.Close(f)
		var st syscall.Stat_t
		if err := syscall.Fstat(f, &st); err != nil {
			return err
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			rights &= onFiles
		}
		// The kernel's struct is packed: 8 bytes of rights, 4 of the file.
		var rule [12]byte
		*(*uint64)(unsafe.Pointer(&rule[0])) = rights & attr.fs
		*(*int32)(unsafe.Pointer(&rule[8])) = int32(f)
		if _, _, e := syscall.RawSyscall6(llAdd, fd, 1, uintptr(unsafe.Pointer(&rule[0])), 0, 0, 0); e != 0 {
			return fmt.Errorf("%s: %w", p, e)
		}
		return nil
	}
	system := []string{"/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/opt", "/nix/store"}
	if b.Net {
		system = append(system, "/run/systemd/resolve", "/run/NetworkManager/resolv.conf", "/run/resolvconf")
	}
	for _, p := range system {
		if err := allow(p, readable, false); err != nil {
			return err
		}
	}
	for _, p := range []string{"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom"} {
		if err := allow(p, fsRead|fsWrite|fsTruncate|fsIoctl, false); err != nil {
			return err
		}
	}
	for _, p := range b.Read {
		if err := allow(p, readable, true); err != nil {
			return err
		}
	}
	for _, p := range b.Write { // no execute: it cannot start what it wrote
		if err := allow(p, attr.fs&^(fsExecute|fsIoctl), true); err != nil {
			return err
		}
	}
	if _, _, e := syscall.RawSyscall(llRestrict, fd, 0, 0); e != 0 {
		return e
	}
	return syscall.Close(int(fd))
}

// ---- system calls: seccomp ----

type bpf struct {
	code   uint16
	jt, jf uint8
	k      uint32
}

// limitCalls refuses what a server has no use for but an attacker does. That
// includes leaving the process group, which the kill switch ends. All
// sockets are refused, or with net all but those of the internet: a local
// socket leads to Docker or the SSH agent, which would undo the sandbox.
func limitCalls(net bool) error {
	const (
		load, jeq, jge, ret = 0x20, 0x15, 0x35, 0x06
		allow, kill, deny   = 0x7fff0000, 0x80000000, 0x00050000 | uint32(syscall.EACCES)
		offCall, offArch    = 0, 4
		offArg0             = 16
	)
	prog := []bpf{
		{load, 0, 0, offArch}, {jeq, 1, 0, auditArch}, {ret, 0, 0, kill},
		{load, 0, 0, offCall},
		{jge, 0, 1, 0x40000000}, {ret, 0, 0, kill}, // amd64's second set of numbers
	}
	for _, n := range deniedCalls {
		prog = append(prog, bpf{jeq, 0, 1, n}, bpf{ret, 0, 0, deny})
	}
	// Typing into the user's terminal: TIOCSTI and TIOCLINUX.
	prog = append(prog, bpf{jeq, 0, 5, syscall.SYS_IOCTL}, bpf{load, 0, 0, offArg0 + 8},
		bpf{jeq, 1, 0, 0x5412}, bpf{jeq, 0, 1, 0x541c}, bpf{ret, 0, 0, deny}, bpf{load, 0, 0, offCall})
	if net {
		prog = append(prog, bpf{jeq, 0, 6, syscall.SYS_SOCKET}, bpf{load, 0, 0, offArg0},
			bpf{jeq, 3, 0, syscall.AF_INET}, bpf{jeq, 2, 0, syscall.AF_INET6}, bpf{jeq, 1, 0, syscall.AF_NETLINK},
			bpf{ret, 0, 0, deny}, bpf{ret, 0, 0, allow})
	} else {
		prog = append(prog, bpf{jeq, 0, 1, syscall.SYS_SOCKET}, bpf{ret, 0, 0, deny})
	}
	prog = append(prog, bpf{ret, 0, 0, allow})
	fprog := struct {
		n uint16
		p *bpf
	}{uint16(len(prog)), &prog[0]}
	const prSetSeccomp, modeFilter = 22, 2
	_, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetSeccomp, modeFilter, uintptr(unsafe.Pointer(&fprog)), 0, 0, 0)
	runtime.KeepAlive(prog)
	if e != 0 {
		return e
	}
	return nil
}
