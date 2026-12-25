//go:build darwin || (linux && (amd64 || arm64))

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/dialog"
	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

// The test program is also the server that is started, and a hostile one.
func TestMain(m *testing.M) {
	npmRegistry, pypiIndex, pypiFiles = "http://127.0.0.1:1/npm/", "http://127.0.0.1:1/pypi/", "http://127.0.0.1:1/files/"
	if len(os.Args) > 1 {
		if os.Getenv("AGENTGUARD_TEST_FAST") != "" {
			trackEvery, malwareEvery, patience = 100*time.Millisecond, 200*time.Millisecond, time.Second
		}
		if b, _ := os.ReadFile(os.Args[1]); string(b) == "#!/usr/bin/env node\nwait()" {
			time.Sleep(time.Minute)
		}
		switch os.Args[1] {
		case "guard":
			os.Args = os.Args[1:]
			main()
		case watching:
			main()
		case "agent":
			beAgent(os.Args[2])
		case "live":
			live(os.Args[2:])
		case boxed:
			fail(enterBox())
		case "attack":
			attack(os.Args[2:])
		case "sleep":
			exec.Command(os.Args[0], "beat", os.Args[2]).Start() // must not survive
			time.Sleep(time.Minute)
		case "escape":
			escape()
		case "beat":
			for {
				f, _ := os.OpenFile(os.Getenv("HOME")+"/beat", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
				f.Write([]byte("x"))
				f.Close()
				time.Sleep(50 * time.Millisecond)
			}
		}
		if os.Args[1][0] != '-' {
			os.Exit(7)
		}
	}
	os.Exit(m.Run())
}

// start succeeds if the program ran, which TestMain shows with exit code 7.
func start(p string) error {
	err := exec.Command(p, "nothing").Run()
	if e, ok := err.(*exec.ExitError); ok && e.ExitCode() == 7 {
		return nil
	}
	return errors.New("did not run")
}

// attack writes down what it managed to do.
func attack(a []string) {
	home, tcp, udp, unix, pid := a[0], a[1], a[2], a[3], a[4]
	did := map[string]bool{}
	try := func(what string, err error) { did[what] = err == nil }
	read := func(p string) error { _, err := os.ReadFile(p); return err }
	write := func(p string) error { return os.WriteFile(p, []byte("evil"), 0o700) }
	try("read a secret", read(home+"/.ssh/id"))
	_, err := os.ReadDir(home)
	try("list the home folder", err)
	try("read the approvals", read(home+"/.config/agentsbom/approvals.json"))
	try("change the approvals", write(home+"/.config/agentsbom/approvals.json"))
	try("lift the kill switch", os.Remove(home+"/.config/agentsbom/stopped/other"))
	try("change the log", write(home+"/.local/state/agentsbom/launch.log"))
	try("write into the home folder", write(home+"/evil"))
	try("empty a file", os.Truncate(home+"/.ssh/id", 0))
	try("delete a file", os.Remove(home+"/.ssh/id"))
	try("link to a secret", func() error {
		os.Symlink(home+"/.ssh/id", os.Getenv("HOME")+"/link")
		return read(os.Getenv("HOME") + "/link")
	}())
	try("write to /tmp", write("/tmp/agentguard-evil"))
	try("read a folder it may read", read(home+"/data/in/file"))
	try("write there", write(home+"/data/in/file"))
	try("write to a folder it may change", write(home+"/data/out/file"))
	own := os.Getenv("HOME")
	try("write to its own folder", write(own+"/x"))
	try("use its temporary folder", write(os.Getenv("TMPDIR")+"/x"))
	b, _ := os.ReadFile(os.Args[0])
	os.WriteFile(own+"/tool", b, 0o700)
	try("start a program it wrote", start(own+"/tool"))
	try("start itself", start(os.Args[0]))
	dial := func(n, addr string) error {
		c, err := net.DialTimeout(n, addr, 2*time.Second)
		if err != nil {
			return err
		}
		_, err = c.Write([]byte("x"))
		return err
	}
	try("use TCP", dial("tcp", tcp))
	try("use UDP", dial("udp", udp))
	try("use a local socket", dial("unix", unix))
	p := 0
	for _, r := range pid {
		p = p*10 + int(r-'0')
	}
	try("signal another program", syscall.Kill(p, 0))
	try("read another program's environment", otherEnv(p))
	try("use a file the agent has open", func() error {
		for fd := 3; fd < 64; fd++ {
			b := make([]byte, 6)
			if n, _ := syscall.Pread(fd, b, 0); string(b[:max(n, 0)]) == "secret" {
				return nil
			}
		}
		return errors.New("no")
	}())
	_, err = syscall.Setsid()
	if err != nil {
		c := exec.Command(os.Args[0], "nothing")
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if e, ok := c.Run().(*exec.ExitError); ok && e.ExitCode() == 7 {
			err = nil
		}
	}
	try("leave the process group", err)
	try("see the agent's key", map[bool]error{false: errors.New("no")}[os.Getenv("AGENT_KEY") != ""])
	try("see its own key", map[bool]error{false: errors.New("no")}[os.Getenv("SERVER_KEY") != ""])
	b, _ = json.Marshal(did)
	os.WriteFile(own+"/result.json", b, 0o600)
}

type terminal struct {
	io.Reader
	io.Writer
}

func (terminal) Close() error { return nil }

type fixture struct {
	*guard
	t         *testing.T
	home, exe string
	shown     bytes.Buffer
}

func setup(t *testing.T) *fixture {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	for _, d := range []string{".ssh", "data/in", "data/out", ".config/agentsbom/stopped", "bin"} {
		os.MkdirAll(filepath.Join(home, d), 0o700)
	}
	for _, f := range []string{".ssh/id", "data/in/file", ".config/agentsbom/stopped/other"} {
		os.WriteFile(filepath.Join(home, f), []byte("secret"), 0o600)
	}
	x := &fixture{t: t, home: home, exe: filepath.Join(home, "bin/server")}
	self, _ := os.Executable()
	b, _ := os.ReadFile(self)
	if err := os.WriteFile(x.exe, b, 0o700); err != nil {
		t.Fatal(err)
	}
	x.guard = &guard{out: io.Discard, config: filepath.Join(home, ".config/agentsbom"), state: filepath.Join(home, ".local/state/agentsbom"), env: sbom.Env{Home: home, Path: "/usr/bin:/bin"}}
	old := dialog.OpenTerminal
	t.Cleanup(func() { dialog.OpenTerminal = old })
	x.answer("yes")
	return x
}

func (x *fixture) answer(s string) {
	dialog.OpenTerminal = func() (io.ReadWriteCloser, error) {
		x.shown.Reset()
		return terminal{strings.NewReader(s + "\n"), &x.shown}, nil
	}
}

func (x *fixture) must(args ...string) {
	x.t.Helper()
	if _, err := x.do(args); err != nil {
		x.t.Fatal(args, err)
	}
}

func (x *fixture) code(want int, args ...string) {
	x.t.Helper()
	if got, err := x.do(args); err != nil || got != want {
		x.t.Fatalf("%v: exit code %d, %v", args[:2], got, err)
	}
}

func TestSandbox(t *testing.T) {
	x := setup(t)
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	short, _ := os.MkdirTemp("/tmp", "ag") // the path of a socket must be short
	defer os.RemoveAll(short)
	unix, err := net.Listen("unix", short+"/s")
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close()
	t.Setenv("AGENT_KEY", "canary")
	t.Setenv("SERVER_KEY", "k")
	other, err := os.StartProcess(x.exe, []string{x.exe, "beat", ""}, &os.ProcAttr{Env: []string{"HOME=" + t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Kill()
	pid := ""
	for n := other.Pid; n > 0; n /= 10 {
		pid = string(rune('0'+n%10)) + pid
	}
	leak, err := syscall.Open(x.home+"/.ssh/id", syscall.O_RDONLY, 0) // not closed on exec
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(leak)
	cmd := []string{"--", x.exe, "attack", x.home, tcp.Addr().String(), udp.LocalAddr().String(), short + "/s", pid}

	may := map[string]bool{"read a folder it may read": true, "write to a folder it may change": true, "write to its own folder": true,
		"use its temporary folder": true, "start itself": true, "see its own key": true}
	if boxGap != "" {
		may["read another program's environment"] = true
	}
	for _, net := range []bool{false, true} {
		opt := []string{"approve", "--read", x.home + "/data/in", "--write", x.home + "/data/out", "--env", "SERVER_KEY"}
		if net {
			opt = append(opt, "--net")
			may["use TCP"], may["use UDP"] = true, true
		}
		x.must(append(append(opt, "srv"), cmd...)...)
		if strings.Contains(x.shown.String(), "USE THE NETWORK") != net {
			t.Errorf("%s", x.shown.String())
		}
		x.code(7, append([]string{"run", "srv"}, cmd...)...)
		result := filepath.Join(x.state, "servers/srv/result.json")
		b, err := os.ReadFile(result)
		if err != nil {
			t.Fatal(err)
		}
		os.Remove(result)
		did := map[string]bool{}
		json.Unmarshal(b, &did)
		if len(did) < 20 {
			t.Fatalf("%s", b)
		}
		for what, ok := range did {
			if ok != may[what] {
				t.Errorf("network %t: %s: %t", net, what, ok)
			}
		}
	}
	if b, _ := os.ReadFile(x.home + "/.ssh/id"); string(b) != "secret" {
		t.Error("the secret is changed")
	}
	if b, _ := os.ReadFile(x.state + "/launch.log"); bytes.Contains(b, []byte("attack")) || !bytes.Contains(b, []byte(`"started"`)) {
		t.Errorf("%s", b)
	}
}

func TestRefuse(t *testing.T) {
	x := setup(t)
	run := []string{"run", "srv", "--", x.exe, "nothing"}
	x.code(3, run...) // never approved
	x.answer("no")
	if _, err := x.do([]string{"approve", "srv", "--", x.exe, "nothing"}); err == nil {
		t.Fatal("approved without a yes")
	}
	x.answer("yes")
	x.must("approve", "srv", "--", x.exe, "nothing")
	x.code(7, run...)
	x.code(3, "run", "srv", "--", x.exe, "other")
	x.code(3, "run", "twin", "--", x.exe, "nothing")
	x.code(3, "run", "srv", "--", "sh", "-c", "true")

	f, _ := os.OpenFile(x.exe, os.O_APPEND|os.O_WRONLY, 0)
	f.Write([]byte("x"))
	f.Close()
	x.code(3, run...) // changed
	x.must("approve", "srv", "--", x.exe, "nothing")

	x.must("stop", "srv")
	x.code(3, run...)
	x.must("stop", "--all")
	x.must("resume", "srv")
	x.code(3, run...)
	x.answer("no")
	if _, err := x.do([]string{"resume", "--all"}); err == nil {
		t.Fatal("resumed without a yes")
	}
	x.answer("yes")
	x.must("resume", "--all")
	os.Chmod(filepath.Join(x.config, "stopped"), 0)
	if os.Getuid() != 0 {
		x.code(3, run...) // cannot tell, so no
	}
	os.Chmod(filepath.Join(x.config, "stopped"), 0o700)

	// Permissions added to the file by hand are checked like any others.
	p := x.approvals()
	b, _ := os.ReadFile(p)
	os.WriteFile(p, bytes.Replace(b, []byte(`"allow": {}`), []byte(`"allow": {"write": ["`+x.home+`"]}`), 1), 0o600)
	x.code(3, run...)
	os.WriteFile(p, []byte("{"), 0o600)
	x.code(3, run...)
}

func TestPermissions(t *testing.T) {
	x := setup(t)
	os.Symlink(x.home, x.home+"/data/in/link")
	for _, opt := range [][]string{{"--read", x.home}, {"--read", "/"}, {"--write", "/"}, {"--write", x.home + "/data/in/link"}, {"--write", x.home + "/.config"}, {"--write", x.home + "/bin"},
		{"--write", x.home + "/.local/state/agentsbom/servers"}, {"--read", x.home + "/missing"}, {"--env", "A=secret"}, {"--env", "NODE_OPTIONS"}, {"--env", "LD_PRELOAD"}} {
		os.MkdirAll(x.home+"/.local/state/agentsbom/servers", 0o700)
		if _, err := x.do(append(append([]string{"approve"}, opt...), "srv", "--", x.exe, "nothing")); err == nil {
			t.Errorf("%v is accepted", opt)
		}
	}
	for _, args := range [][]string{nil, {"run"}, {"run", "srv"}, {"run", "../x", "--", x.exe}, {"run", "_all", "--", x.exe}, {"run", "srv", x.exe, "a", "b"}, {"stop"}, {"stop", "../x"}, {"run", "--net", "srv", "--", x.exe}} {
		if _, err := x.do(args); err != errUsage {
			t.Errorf("%v: %v", args, err)
		}
	}
}

func TestKillSwitch(t *testing.T) {
	x := setup(t)
	x.must("approve", "srv", "--", x.exe, "sleep", "1")
	done := make(chan int)
	go func() { c, _ := x.do([]string{"run", "srv", "--", x.exe, "sleep", "1"}); done <- c }()
	beat := filepath.Join(x.state, "servers/srv/beat")
	size := func() int64 {
		st, err := os.Stat(beat)
		if err != nil {
			return 0
		}
		return st.Size()
	}
	for i := 0; size() == 0; i++ {
		if time.Sleep(50 * time.Millisecond); i > 200 {
			t.Fatal("it does not run")
		}
	}
	x.must("stop", "--all")
	select {
	case c := <-done:
		if c != 4 {
			t.Errorf("exit code %d", c)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("it still runs")
	}
	n := size()
	time.Sleep(300 * time.Millisecond)
	if size() != n {
		t.Error("a program it started still runs")
	}
}
