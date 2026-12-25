//go:build darwin || (linux && (amd64 || arm64))

package main

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/dialog"
)

// beAgent is an agent that starts programs in every way that makes them hard
// to find, and then waits.
func beAgent(plugin string) {
	run := func(own bool, args ...string) {
		c := exec.Command(os.Args[0], append([]string{"live"}, args...)...)
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: own}
		if c.Start() == nil {
			go c.Wait()
		}
	}
	run(false, "child")
	run(true, "stubborn")
	run(true, "parent")
	run(false, "plugin", plugin+"/lint.js")
	run(false, "twin", plugin+"-other/lint.js")
	time.Sleep(time.Minute)
}

// live writes to a file as long as it runs.
func live(a []string) {
	switch a[0] {
	case "stubborn":
		signal.Ignore(syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT)
	case "parent": // leaves a child without parent, in this group
		time.Sleep(300 * time.Millisecond)
		exec.Command(os.Args[0], "live", "orphan").Start()
		time.Sleep(300 * time.Millisecond)
		os.Exit(0)
	}
	for range 1200 {
		os.WriteFile(filepath.Join(os.Getenv("HOME"), "live-"+a[0]), []byte(strconv.Itoa(os.Getpid())), 0o600)
		time.Sleep(50 * time.Millisecond)
	}
	os.Exit(0)
}

func (x *fixture) lives(who string) bool {
	st, err := os.Stat(filepath.Join(x.home, "live-"+who))
	return err == nil && time.Since(st.ModTime()) < 500*time.Millisecond
}

func (x *fixture) waitFor(what string, f func() bool) {
	x.t.Helper()
	for range 200 {
		if f() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	x.t.Fatal("not in time: " + what)
}

const lint = ".claude/plugins/cache/shop/lint/1.0.0"

func agentSetup(t *testing.T) *fixture {
	x := setup(t)
	x.env.Path = filepath.Join(x.home, "bin")
	os.Link(x.exe, filepath.Join(x.home, "bin/claude"))
	x.write(".claude/plugins/installed_plugins.json", `{"version":2,"plugins":{"lint@shop":[{"scope":"user","installPath":"`+x.home+"/"+lint+`","version":"1.0.0"}]}}`)
	x.write(".claude/settings.json", `{"enabledPlugins":{"lint@shop":true}}`)
	x.write(lint+"/.claude-plugin/plugin.json", `{"name":"lint"}`)
	x.write(lint+"/lint.js", "lint()")
	x.write("work/app/x", "")
	t.Chdir(filepath.Join(x.home, "work/app"))
	old := execAgent
	t.Cleanup(func() { execAgent = old })
	execAgent = func(string, []string, []string) error { return errors.New("only approved") }
	x.fails("only approved", "start", "claude", "agent", x.home+"/"+lint)
	return x
}

// agent starts the real thing, as a program of its own.
func (x *fixture) agent() (*exec.Cmd, chan struct{}) {
	x.t.Helper()
	c := exec.Command(x.exe, "guard", "start", "claude", "agent", x.home+"/"+lint)
	c.Env = []string{"HOME=" + x.home, "PATH=" + x.env.Path, "AGENTGUARD_TEST_FAST=1"}
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Stderr = os.Stderr
	if err := c.Start(); err != nil {
		x.t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { c.Wait(); close(done) }()
	x.t.Cleanup(func() { syscall.Kill(-c.Process.Pid, syscall.SIGKILL) })
	x.waitFor("the agent runs", func() bool {
		return x.lives("child") && x.lives("stubborn") && x.lives("orphan") && x.lives("plugin") && x.lives("twin")
	})
	x.waitFor("the orphan is one", func() bool {
		all, _ := processes()
		pid, _ := strconv.Atoi(x.read("live-orphan"))
		p, ok := all[all[pid].parent]
		return pid > 0 && (!ok || !strings.Contains(commandLine(p.ID.PID), "parent"))
	})
	return c, done
}

func (x *fixture) allGone(done chan struct{}) {
	x.t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		x.t.Fatal("the agent still runs")
	}
	x.waitFor("nothing is noted any more", func() bool { l, _ := os.ReadDir(x.agentsDir()); return len(l) == 0 })
	time.Sleep(600 * time.Millisecond)
	for _, who := range []string{"child", "stubborn", "orphan", "plugin", "twin"} {
		if x.lives(who) {
			x.t.Errorf("%s still runs", who)
		}
	}
}

func quick(t *testing.T) {
	a, b, c := trackEvery, malwareEvery, patience
	trackEvery, malwareEvery, patience = 100*time.Millisecond, 200*time.Millisecond, time.Second
	t.Cleanup(func() { trackEvery, malwareEvery, patience = a, b, c })
}

func TestStopAgent(t *testing.T) {
	quick(t)
	x := agentSetup(t)
	bystander := exec.Command(x.exe, "live", "bystander")
	bystander.Env = []string{"HOME=" + x.home}
	bystander.Start()
	defer bystander.Process.Kill()
	_, done := x.agent()
	x.must("stop", "codex") // another one
	if !x.lives("child") {
		t.Fatal("the wrong agent is ended")
	}
	x.must("stop", "claude")
	x.allGone(done)
	if !x.lives("bystander") {
		t.Error("a program that does not belong to the agent is ended")
	}
	x.code(3, "start", "claude", "agent", x.home+"/"+lint)
	x.must("resume", "claude")

	// Suspended, and without its watcher.
	c, done := x.agent()
	all, _ := processes()
	for pid, p := range all {
		if p.parent == c.Process.Pid && strings.Contains(commandLine(pid), watching) {
			syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	syscall.Kill(c.Process.Pid, syscall.SIGSTOP)
	x.must("stop", "--all")
	x.allGone(done)
	x.must("resume", "--all")

	// It ends by itself: nothing is left about it.
	c, done = x.agent()
	c.Process.Kill()
	<-done
	x.waitFor("the watcher ends", func() bool { l, _ := os.ReadDir(x.agentsDir()); return len(l) == 0 })
	for _, who := range []string{"child", "stubborn", "orphan", "plugin", "twin"} {
		if pid, _ := strconv.Atoi(x.read("live-" + who)); pid > 1 {
			syscall.Kill(pid, syscall.SIGKILL)
		}
	}
}

// What must never be ended, whatever the file says.
func TestMembers(t *testing.T) {
	p := func(pid, parent, group int, start string) process {
		return process{ID: procID{pid, start}, parent: parent, group: group}
	}
	all := map[int]process{}
	for _, x := range []process{p(1, 0, 1, "a"), p(50, 1, 50, "shell"), p(100, 50, 50, "agent"), p(101, 50, 50, "pipe"), p(102, 100, 102, "tool"), p(103, 102, 102, "deep"),
		p(104, 1, 90, "of a group whose leader ended"), p(105, 1, 91, "stranger"), p(91, 1, 91, "took the number of one that ended"), p(106, 1, 1, "x")} {
		all[x.ID.PID] = x
	}
	r := &running{"claude", []procID{{100, "agent"}, {90, "ended"}, {91, "ended"}, {92, "ended"}}}
	alive, known := r.members(all)
	pids := func(l []procID) (out []int) {
		for _, id := range l {
			out = append(out, id.PID)
		}
		return out
	}
	a := pids(alive)
	slices.Sort(a)
	if !slices.Equal(a, []int{100, 102, 103, 104}) {
		t.Error(a)
	}
	if k := pids(known); !slices.Equal(k, []int{100, 90, 102, 103, 104}) {
		t.Error(k)
	}
	for _, bad := range []string{"", "{}", `{"name":"x","procs":[{"pid":1,"start":"a"}]}`, `{"name":"x","procs":[{"pid":-5,"start":"a"}]}`, `{"name":"x","procs":[{"pid":7}]}`} {
		f := filepath.Join(t.TempDir(), "x.json")
		os.WriteFile(f, []byte(bad), 0o600)
		if _, err := readRunning(f); err == nil {
			t.Errorf("%s is accepted", bad)
		}
	}
	all, err := processes()
	if err != nil || all[os.Getpid()].parent != os.Getppid() || all[os.Getpid()].ID.Start == "" || !strings.Contains(commandLine(os.Getpid()), os.Args[0]) {
		t.Error(err, all[os.Getpid()], commandLine(os.Getpid()))
	}
}

func TestStopPlugin(t *testing.T) {
	quick(t)
	x := agentSetup(t)
	x.write(".claude/skills/pdf/SKILL.md", "---\nname: pdf\ndescription: x\n---\nread it")
	x.fails("only approved", "start", "claude")
	_, done := x.agent()
	x.fails("no plugin", "stop", "--plugin", "none")
	x.must("stop", "--plugin", "lint")
	time.Sleep(600 * time.Millisecond)
	if x.lives("plugin") || !x.lives("child") || !x.lives("twin") || !x.lives("orphan") {
		t.Error("only the programs of the plugin are to end", x.lives("plugin"), x.lives("child"), x.lives("twin"), x.lives("orphan"))
	}
	if _, err := os.Lstat(filepath.Join(x.home, lint)); err == nil {
		t.Error("the plugin is still there")
	}
	x.must("stop", "claude")
	x.allGone(done)
	x.must("resume", "claude")

	// The agent starts without it, and without a question.
	yes := dialog.OpenTerminal
	dialog.OpenTerminal = func() (io.ReadWriteCloser, error) { return nil, errors.New("no terminal") }
	x.fails("only approved", "start", "claude")
	x.fails("needs a terminal", "resume", "--plugin", "lint")
	x.write(lint+"/lint.js", "installed again")
	x.code(3, "start", "claude")
	dialog.OpenTerminal = yes
	x.fails("something else", "resume", "--plugin", "lint")
	x.must("stop", "--plugin", "lint")
	x.code(0, "stop", "--plugin", "pdf")
	os.RemoveAll(filepath.Join(x.home, lint))
	x.must("resume", "--plugin", "pdf")
	if x.read(".claude/skills/pdf/SKILL.md") == "" {
		t.Error("the skill is not back")
	}
}

func TestMalwareWhileRunning(t *testing.T) {
	quick(t)
	t.Run("server", func(t *testing.T) {
		x, d := setup(t), osvServer(t)
		x.must("update")
		cmd, _ := x.mail("1.0.0", "wait()")
		x.must(with("approve", cmd)...)
		done := make(chan int)
		go func() { c, _ := x.do(with("run", cmd)); done <- c }()
		x.waitFor("it runs", func() bool { return strings.Contains(x.logged(), `"started"`) })
		os.WriteFile(filepath.Join(x.state, "malware/npm.zip"), []byte("damaged"), 0o600)
		time.Sleep(700 * time.Millisecond)
		select {
		case <-done:
			t.Fatal("ended without a reason")
		default:
		}
		d.add("npm/MAL-2026-3", 1, "mail", "")
		x.must("update")
		select {
		case c := <-done:
			if c != 4 || !strings.Contains(x.logged(), "MAL-2026-3") {
				t.Error(c, x.logged())
			}
		case <-time.After(10 * time.Second):
			t.Fatal("it still runs")
		}
	})
	t.Run("agent", func(t *testing.T) {
		x, d := agentSetup(t), osvServer(t)
		x.must("update")
		// The plugin brings a server; it is approved once more with it.
		_, dir := x.mail("1.0.0", "x")
		x.env.Path = filepath.Join(x.home, "bin")
		x.write(lint+"/.claude-plugin/plugin.json", `{"name":"lint","mcpServers":{"post":{"command":"node","args":["`+x.home+"/"+dir+`/node_modules/good/cli.js"]}}}`)
		x.write(dir+"/node_modules/good/package.json", `{"name":"good","version":"1.0.0","bin":"cli.js"}`)
		x.write(dir+"/node_modules/good/cli.js", "x")
		x.fails("only approved", "start", "claude")
		_, done := x.agent()
		d.add("npm/MAL-2026-5", 2, "good", "")
		x.must("update")
		x.allGone(done)
		x.code(3, "start", "claude")
		x.must("stop", "--plugin", "lint")
		x.fails("only approved", "start", "claude")
	})
}
