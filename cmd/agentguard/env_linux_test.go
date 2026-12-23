package main

import (
	"errors"
	"os"
	"strconv"
)

func otherEnv(pid int) error {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/environ")
	if err == nil && len(b) == 0 {
		err = errors.New("empty")
	}
	return err
}
