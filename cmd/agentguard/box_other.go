//go:build !darwin && !(linux && (amd64 || arm64))

package main

import (
	"errors"
	"os"
)

const (
	boxed  = "__box"
	boxGap = ""
)

var errNoBox = errors.New("there is no sandbox for this system yet, so nothing was started")

func enterBox() error                      { return errNoBox }
func startBox(b *box) (*os.Process, error) { return nil, errNoBox }
