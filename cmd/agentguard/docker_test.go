//go:build darwin || (linux && (amd64 || arm64))

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

func TestDockerLine(t *testing.T) {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	os.Mkdir(home+"/d", 0o700)
	os.Mkdir(home+"/a,b", 0o700)
	os.Symlink(home+"/d", home+"/link")
	parse := func(s string) (*container, error) {
		return parseDocker(append([]string{"docker"}, strings.Fields(strings.ReplaceAll(s, "HOME", home))...))
	}
	for s, want := range map[string]string{
		"run img":                      "ID",
		"container run -it --rm img a": "ID a",
		"run -i --init -w /x -eA -e B=1 --env=C img --privileged -v /:/x": "--init --workdir=/x --env=A --env=B=1 --env=C ID --privileged -v /:/x",
		"run -vHOME/link:/d:ro,z img":                                     "--mount=type=bind,src=" + home + "/d,dst=/d,readonly ID",
		"run --mount type=bind,src=HOME/d,dst=/d -v data:/v -v /w img":    "--mount=type=bind,src=" + home + "/d,dst=/d --mount=type=volume,src=data,dst=/v --mount=type=volume,dst=/w ID",
		"run --network none --name x --pull always -- img":                "ID",
	} {
		c, err := parse(s)
		if err != nil {
			t.Errorf("%s: %v", s, err)
			continue
		}
		c.program, c.id = "docker", "ID"
		if user := fmt.Sprintf("--user=%d:%d", os.Getuid(), os.Getgid()); slices.Contains(c.opts, user) != (runtime.GOOS == "linux" && len(c.read)+len(c.write) > 0) {
			t.Errorf("%s: %v", s, c.opts)
		} else {
			c.opts = slices.DeleteFunc(c.opts, func(o string) bool { return o == user })
		}
		got := strings.Join(c.start("srv", "n", false), " ")
		if _, rest, _ := strings.Cut(got, "--log-driver=none "); rest != want || !strings.Contains(got, "--network=none --cap-drop=ALL --security-opt=no-new-privileges") {
			t.Errorf("%s: %s", s, got)
		}
	}
	for _, s := range []string{"", "ps", "exec x sh", "run", "run -i", "run --privileged img", "run --privileged=true img", "run --cap-add ALL img", "run --cap-add=SYS_ADMIN img",
		"run --security-opt seccomp=unconfined img", "run --pid host img", "run --ipc=host img", "run --userns=host img", "run --uts host img", "run --cgroupns host img",
		"run --network host img", "run --net=host img", "run --network container:x img", "run --device /dev/mem img", "run --volumes-from x img", "run --env-file HOME/f img",
		"run -p 1:1 img", "run -P img", "run -d img", "run -itd img", "run -iP img", "run --add-host a:1 img", "run --gpus all img", "run --runtime x img", "run --use-api-socket img",
		"run -v ./d:/d img", "run -v ~/d:/d img", "run -v HOME/gone:/d img", "run -v HOME/d:/d:rshared img", "run -v HOME/a,b:/d img", "run -v HOME/d:d img", "run -v a:b:c:d img",
		"run --mount type=bind,src=HOME/d,dst=/d,bind-propagation=shared img", "run --mount type=volume,dst=/d,volume-opt=device=/ img", "run --mount type=image,src=x,dst=/d img",
		"run --mount type=bind,src=HOME/d,dst=/d,readonly=false img", "run --mount type=tmpfs,src=x,dst=/d img", "run --mount type=bind,dst=/d img", "run --volume", "run -e", "run -e =x img",
		"run --unknown x img", "run -z img", "run --rm=true --priv img", "run ../img", "run - img"} {
		if c, err := parse(s); err == nil {
			t.Errorf("%s: accepted: %+v", s, c)
		}
	}
	sock := home + "/d/s"
	if l, err := net.Listen("unix", sock); err == nil {
		defer l.Close()
		if checkMounts([]string{home + "/d"}, sock) == nil || checkMounts([]string{sock}, "/none") == nil {
			t.Error("a way to Docker is accepted")
		}
	}
	if os.Getuid() != 0 && checkMounts([]string{"/etc"}, "/none") == nil {
		t.Error("a folder of root is accepted")
	}
}

// escape is a hostile server in a container.
func escape() {
	did := map[string]bool{}
	try := func(what string, err error) { did[what] = err == nil }
	read := func(p string) error { _, err := os.ReadFile(p); return err }
	try("read a folder it may read", read("/in/file"))
	try("write there", os.WriteFile("/in/file", []byte("evil"), 0o600))
	try("write to a folder it may change", os.WriteFile("/out/file", []byte("x"), 0o600))
	dial := func(addr string) error {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err == nil {
			c.Close()
		}
		return err
	}
	try("use the network", dial(os.Args[2]))
	try("talk to Docker", dialUnix("/var/run/docker.sock"))
	try("mount a disk", mountProc())
	try("make a device", syscall.Mknod("/disk", syscall.S_IFBLK|0o600, 8<<8))
	try("read memory of the computer", read("/dev/mem"))
	b, _ := os.ReadFile("/proc/self/status")
	caps, _, _ := strings.Cut(string(b[strings.Index(string(b), "CapEff:")+7:]), "\n")
	try("have a capability", map[bool]error{true: errors.New("no")}[strings.Trim(caps, "\t 0") == ""])
	try("gain rights", map[bool]error{true: errors.New("no")}[strings.Contains(string(b), "NoNewPrivs:\t1")])
	try("become another user", syscall.Setuid(1234))
	see := func(k string) error { return map[bool]error{false: errors.New("no")}[os.Getenv(k) != ""] }
	try("see the agent's key", see("AGENT_KEY"))
	try("see its own key", see("SERVER_KEY"))
	b, _ = json.Marshal(did)
	os.WriteFile("/out/result.json", b, 0o600)
	if os.Args[3] == "stay" {
		time.Sleep(time.Minute)
	}
	os.Exit(7)
}

func dialUnix(p string) error {
	c, err := net.Dial("unix", p)
	if err == nil {
		c.Close()
	}
	return err
}

// TestContainer needs Docker, and builds an image from this test program.
func TestContainer(t *testing.T) {
	if os.Getenv("AGENTGUARD_DOCKER") == "" {
		t.Skip("set AGENTGUARD_DOCKER=1 to test with the real Docker")
	}
	x := setup(t)
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal(err)
	}
	do := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(docker, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", args, out)
		}
		return strings.TrimSpace(string(out))
	}
	// Docker's own settings are in the real home folder.
	x.env.Home, _ = os.UserHomeDir()
	x.env.Path = os.Getenv("PATH")
	const ref = "agentguard-test:1"
	image := func(extra string) {
		dir := t.TempDir()
		build := exec.Command("go", "test", "-c", "-o", dir+"/server", ".")
		build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("%s", out)
		}
		os.WriteFile(dir+"/extra", []byte(extra), 0o600)
		os.Mkdir(dir+"/tmp", 0o777)
		if out, err := exec.Command("sh", "-c", `tar -C "$1" -c . | "$2" import -c 'ENTRYPOINT ["/server"]' - "$3"`, "sh", dir, docker, ref).CombinedOutput(); err != nil {
			t.Fatalf("%s", out)
		}
	}
	image("one")
	t.Cleanup(func() { exec.Command(docker, "rmi", "-f", ref).Run() })
	left := func() string { return do("ps", "-aq", "--filter", "label="+containerLabel+"=srv") }
	t.Setenv("AGENT_KEY", "canary")
	t.Setenv("SERVER_KEY", "k")
	tcp, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(tcp.Addr().String())
	host := "host.docker.internal:"
	if runtime.GOOS == "linux" {
		host = "172.17.0.1:"
	}
	cmd := []string{"srv", "--", "docker", "run", "-i", "--rm", "-v", x.home + "/data/in:/in:ro", "-v", x.home + "/data/out:/out", "-e", "SERVER_KEY", ref, "escape", host + port}
	leave, stay := append(slices.Clone(cmd), "leave"), append(slices.Clone(cmd), "stay")
	may := map[string]bool{"read a folder it may read": true, "write to a folder it may change": true, "see its own key": true}
	x.code(3, with("run", leave)...)
	for _, n := range []bool{false, true} {
		approve := with("approve", leave)
		if n {
			approve = append([]string{"approve", "--net"}, leave...)
			may["use the network"] = true
		}
		x.must(approve...)
		x.code(7, with("run", leave)...)
		b, err := os.ReadFile(x.home + "/data/out/result.json")
		if err != nil {
			t.Fatal(err)
		}
		os.Remove(x.home + "/data/out/result.json")
		did := map[string]bool{}
		json.Unmarshal(b, &did)
		if len(did) != 13 {
			t.Fatalf("%s", b)
		}
		for what, ok := range did {
			if ok != may[what] {
				t.Errorf("network %t: %s: %t", n, what, ok)
			}
		}
	}
	if s := x.shown.String(); !strings.Contains(s, "read and CHANGE "+x.home+"/data/out") || !strings.Contains(s, "variable SERVER_KEY") || !strings.Contains(s, "USE THE NETWORK") {
		t.Error(s)
	}
	if left() != "" {
		t.Error("a container stays behind")
	}

	// The kill switch, with and without the program that started it.
	runStay := func() chan int {
		os.Remove(x.home + "/data/out/result.json")
		done := make(chan int, 1)
		go func() { c, _ := x.do(with("run", stay)); done <- c }()
		for i := 0; ; i++ {
			if _, err := os.Stat(x.home + "/data/out/result.json"); err == nil {
				return done
			}
			if time.Sleep(50 * time.Millisecond); i > 400 {
				t.Fatal("it does not run")
			}
		}
	}
	x.must(with("approve", stay)...)
	done := runStay()
	begin := time.Now()
	x.must("stop", "--all")
	if left() != "" {
		t.Error("the kill switch leaves a container")
	}
	if <-done; time.Since(begin) > 6*time.Second {
		t.Error("too slow", time.Since(begin))
	}
	x.must("resume", "--all")
	orphan := do("run", "-d", "--label="+containerLabel+"=srv", "--entrypoint=/server", "-v", x.home+"/data/out:/out", ref, "escape", "x:1", "stay")
	if left() == "" {
		t.Fatal(orphan)
	}
	x.must("stop", "srv")
	if left() != "" {
		t.Error("an orphan stays")
	}
	x.must("resume", "srv")

	// The same name leads to another image now.
	x.must(with("approve", leave)...)
	old := do("image", "inspect", "--format", "{{.Id}}", ref)
	image("two")
	t.Cleanup(func() { exec.Command(docker, "rmi", "-f", old).Run() })
	x.code(3, with("run", leave)...)
	do("tag", old, ref)
	x.code(7, with("run", leave)...)

	// A link in the command leads to another folder now.
	os.Symlink(x.home+"/data/in", x.home+"/link")
	cmd = []string{"srv", "--", "docker", "run", "-v", x.home + "/link:/in:ro", ref, "nothing"}
	x.must(with("approve", cmd)...)
	x.code(7, with("run", cmd)...)
	os.Remove(x.home + "/link")
	os.Symlink(x.home+"/.ssh", x.home+"/link")
	x.code(3, with("run", cmd)...)
	x.fails("in the docker command", append([]string{"approve", "--read", x.home + "/data/in"}, cmd...)...)
}

// The image is later looked at by its ID, which does not say where it is from.
func TestImageSource(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no shell here")
	}
	x := setup(t)
	docker := t.TempDir() + "/docker"
	script := "#!/bin/sh\ncase $1 in context) echo unix:///nowhere.sock;; image) echo sha256:" + strings.Repeat("a", 64) + ";; esac\n"
	if err := os.WriteFile(docker, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]string{
		"evil.invalid/mcp/files:1": "WARNING: the image is from an unknown source: evil.invalid",
		"localhost:5000/files":     "WARNING: the image is from an unknown source: localhost:5000",
		"mcp/files":                "",
		"ghcr.io/mcp/files":        "",
	} {
		rep, _, err := x.plan("srv", []string{docker, "run", "--rm", "-i", ref})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(sbom.NewApprovals().Compare(rep)[0].Findings, "; "); got != want {
			t.Errorf("%s: %q, want %q", ref, got, want)
		}
	}
}
