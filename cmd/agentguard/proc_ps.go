//go:build !linux

package main

import (
	"errors"
	"os/exec"
	"strconv"
	"strings"
)

func ps(args ...string) (string, error) {
	c := exec.Command("/bin/ps", args...)
	c.Env = []string{"LC_ALL=C", "TZ=UTC"} // the time of a start must always look the same
	b, err := c.Output()
	return string(b), err
}

// processes lists every program that runs, by its number.
func processes() (map[int]process, error) {
	s, err := ps("-axo", "pid=,ppid=,pgid=,stat=,lstart=")
	if err != nil {
		return nil, err
	}
	all := map[int]process{}
	for l := range strings.Lines(s) {
		f := strings.Fields(l)
		if len(f) < 9 {
			continue
		}
		pid, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		p := process{ID: procID{pid, strings.Join(f[4:], " ")}, dead: f[3][0] == 'Z'}
		p.parent, _ = strconv.Atoi(f[1])
		p.group, _ = strconv.Atoi(f[2])
		all[pid] = p
	}
	if len(all) == 0 {
		return nil, errors.New("ps lists no programs")
	}
	return all, nil
}

// commandLine is what a program was started with, but not its environment.
func commandLine(pid int) string {
	s, _ := ps("-wwo", "command=", "-p", strconv.Itoa(pid))
	return s
}
