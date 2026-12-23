package main

import "errors"

func mountProc() error { return errors.New("only in a container") }
