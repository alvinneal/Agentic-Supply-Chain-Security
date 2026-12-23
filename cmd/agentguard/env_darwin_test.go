package main

import (
	"bytes"
	"errors"
	"syscall"
	"unsafe"
)

// otherEnv asks the kernel for the arguments and environment of a program.
func otherEnv(pid int) error {
	mib := [3]int32{1, 49, int32(pid)} // CTL_KERN, KERN_PROCARGS2
	b := make([]byte, 1<<18)
	n := uintptr(len(b))
	_, _, e := syscall.Syscall6(syscall.SYS___SYSCTL, uintptr(unsafe.Pointer(&mib[0])), 3, uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)), 0, 0)
	if e != 0 {
		return e
	}
	if !bytes.Contains(b[:n], []byte("HOME=")) {
		return errors.New("no environment")
	}
	return nil
}
