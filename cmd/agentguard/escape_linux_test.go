package main

import "syscall"

func mountProc() error { return syscall.Mount("proc", "/tmp", "proc", 0, "") }
