package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/dialog"
	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

// container is a "docker run" command line. It is never run as it is:
// what is known to be safe is taken from it, and anything else refused.
type container struct {
	program string // docker itself
	id      string // of the image, over all of its contents
	ref     string
	trace   []string // options that decide what the image starts
	opts    []string // these and others that are passed on
	mounts  []string
	command []string
	read    []string // folders of this computer it sees
	write   []string
	env     []string // variables it gets from the agent
	notes   []string // for the user
}

var (
	imageRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`)
	imageIDRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	volumeRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]+$`)
	shortOpts = map[byte]string{'i': "--interactive", 't': "--tty", 'q': "--quiet", 'v': "--volume", 'e': "--env", 'w': "--workdir", 'u': "--user", 'm': "--memory", 'h': "--hostname", 'l': "--label"}
)

const containerLabel = "agentguard"

func isDocker(argv []string) bool { return path.Base(argv[0]) == "docker" }

func parseDocker(argv []string) (*container, error) {
	args := argv[1:]
	if len(args) > 0 && args[0] == "container" {
		args = args[1:]
	}
	if len(args) == 0 || args[0] != "run" {
		return nil, errors.New(`only "docker run" is supported`)
	}
	args = args[1:]
	c := &container{}
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		a := args[0]
		args = args[1:]
		if a == "--" {
			break
		}
		name, val, has := strings.Cut(a, "=")
		if !strings.HasPrefix(a, "--") { // -it, -eNAME, -e NAME
			if len(a) < 2 || shortOpts[a[1]] == "" {
				return nil, fmt.Errorf("the option %s of docker is not allowed here", a)
			}
			name, val, has = shortOpts[a[1]], strings.TrimPrefix(a[2:], "="), len(a) > 2
			if strings.IndexByte("itq", a[1]) >= 0 {
				if has { // the rest are more options
					args = append([]string{"-" + a[2:]}, args...)
				}
				continue
			}
		}
		switch name {
		case "--rm", "--interactive", "--tty", "--quiet": // decided here
			continue
		case "--init", "--read-only":
			c.opts = append(c.opts, a)
			continue
		}
		if !has {
			if len(args) == 0 {
				return nil, fmt.Errorf("the option %s of docker has no value", name)
			}
			val, args = args[0], args[1:]
		}
		var err error
		switch name {
		case "--name", "--pull", "--label": // decided here
		case "--entrypoint", "--workdir":
			c.trace = append(c.trace, name+"="+val)
			c.opts = append(c.opts, name+"="+val)
		case "--user", "--platform", "--memory", "--cpus", "--shm-size", "--hostname":
			c.opts = append(c.opts, name+"="+val)
		case "--network", "--net":
			if val != "none" {
				err = errors.New("leave out --network: a container has no network unless you approve it with --net")
			}
		case "--env":
			key, _, set := strings.Cut(val, "=")
			if !envRE.MatchString(key) {
				err = errors.New("a variable for docker has no valid name")
			} else if set {
				c.notes = append(c.notes, "the variable "+key+" is set to a fixed value")
			} else {
				c.env = append(c.env, key)
			}
			c.opts = append(c.opts, "--env="+val)
		case "--volume":
			err = c.volume(val)
		case "--mount":
			err = c.mount(val)
		default:
			err = fmt.Errorf("the option %s of docker is not allowed here: it can open a way out of the container, or its effect is not known", name)
		}
		if err != nil {
			return nil, err
		}
	}
	if len(args) == 0 || !imageRE.MatchString(args[0]) {
		return nil, errors.New("no image on the docker command line")
	}
	c.ref, c.command = args[0], args[1:]
	// On Linux files keep their owner in a container, and one without rights
	// cannot open those of the user, not even as root.
	if runtime.GOOS == "linux" && len(c.read)+len(c.write) > 0 && !slices.ContainsFunc(c.opts, func(o string) bool { return strings.HasPrefix(o, "--user=") }) {
		c.opts = append(c.opts, fmt.Sprintf("--user=%d:%d", os.Getuid(), os.Getgid()))
	}
	return c, nil
}

// volume reads "-v SOURCE:TARGET:OPTIONS".
func (c *container) volume(s string) error {
	p := strings.Split(s, ":")
	if len(p) == 1 {
		return c.add("volume", "", p[0], false)
	}
	readonly := false
	if len(p) == 3 {
		for _, o := range strings.Split(p[2], ",") {
			switch o {
			case "ro":
				readonly = true
			case "rw", "z", "Z", "cached", "delegated", "consistent":
			default:
				return fmt.Errorf("the option %s of a mounted folder is not allowed here", o)
			}
		}
	}
	if len(p) > 3 {
		return errors.New("a mounted folder cannot be understood")
	}
	kind := "volume"
	if !volumeRE.MatchString(p[0]) {
		kind = "bind"
	}
	return c.add(kind, p[0], p[1], readonly)
}

// mount reads "--mount type=bind,src=SOURCE,dst=TARGET,readonly".
func (c *container) mount(s string) error {
	kind, src, dst, readonly := "volume", "", "", false
	for _, f := range strings.Split(s, ",") {
		k, v, has := strings.Cut(f, "=")
		switch {
		case k == "type":
			kind = v
		case k == "src" || k == "source":
			src = v
		case k == "dst" || k == "destination" || k == "target":
			dst = v
		case (k == "readonly" || k == "ro") && (!has || v == "true" || v == "1"):
			readonly = true
		default:
			return fmt.Errorf("the option %s of --mount is not allowed here", k)
		}
	}
	return c.add(kind, src, dst, readonly)
}

func (c *container) add(kind, src, dst string, readonly bool) error {
	if !path.IsAbs(dst) || strings.ContainsAny(src+dst, ",\"\r\n") {
		return errors.New("a mounted folder cannot be understood")
	}
	switch kind {
	case "tmpfs":
		if src != "" {
			return errors.New("a mounted folder cannot be understood")
		}
	case "volume":
		if src != "" && !volumeRE.MatchString(src) {
			return errors.New("the name of a Docker volume is not valid")
		}
		if src != "" {
			does := "read and CHANGE"
			if readonly {
				does = "read"
			}
			c.notes = append(c.notes, does+" the Docker volume "+src)
		}
	case "bind":
		if !filepath.IsAbs(src) {
			return errors.New("give the full path of a folder that is mounted")
		}
		real, err := filepath.EvalSymlinks(src)
		if err != nil {
			return fmt.Errorf("%s does not exist or cannot be read", src)
		}
		if src = real; strings.ContainsAny(src, ",\"\r\n") {
			return errors.New("a mounted folder cannot be understood")
		}
		if readonly {
			c.read = append(c.read, src)
		} else {
			c.write = append(c.write, src)
		}
	default:
		return fmt.Errorf("mounts of the type %s are not allowed here", kind)
	}
	m := "--mount=type=" + kind
	if src != "" {
		m += ",src=" + src
	}
	if m += ",dst=" + dst; readonly {
		m += ",readonly"
	}
	c.mounts = append(c.mounts, m)
	return nil
}

func (g *guard) find(program string) (string, error) {
	if strings.Contains(program, "/") {
		return filepath.Abs(program)
	}
	for _, d := range filepath.SplitList(g.env.Path) {
		p := filepath.Join(d, program)
		if st, err := os.Stat(p); err == nil && filepath.IsAbs(d) && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", errors.New(program + " is not on PATH")
}

func (g *guard) dockerEnv() []string {
	env := []string{"HOME=" + g.env.Home, "PATH=" + g.env.Path}
	for _, e := range []string{"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "XDG_RUNTIME_DIR"} {
		if v, ok := os.LookupEnv(e); ok {
			env = append(env, e+"="+v)
		}
	}
	return env
}

// docker runs a docker command that starts nothing from an image.
func (g *guard) docker(program string, wait time.Duration, out io.Writer, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	var why bytes.Buffer
	cmd.Env, cmd.Stdout, cmd.Stderr = g.dockerEnv(), out, &why
	if err := cmd.Run(); err != nil {
		if l, _, _ := strings.Cut(strings.TrimSpace(why.String()), "\n"); l != "" {
			return errors.New("docker: " + l)
		}
		return fmt.Errorf("docker: %w", err)
	}
	return nil
}

func (g *guard) dockerLine(program string, args ...string) (string, error) {
	var b bytes.Buffer
	err := g.docker(program, 20*time.Second, &b, args...)
	return strings.TrimSpace(b.String()), err
}

// planContainer finds the image a command would start now. What is approved
// is the docker program and the image's ID, which covers all of its contents.
func (g *guard) planContainer(v sbom.Server) (*sbom.Report, *launch, error) {
	c, err := parseDocker(append([]string{v.Command}, v.Args...))
	if err != nil {
		return nil, nil, err
	}
	if c.program, err = g.find(v.Command); err != nil {
		return nil, nil, err
	}
	real, err := filepath.EvalSymlinks(c.program)
	if err != nil {
		return nil, nil, err
	}
	f, err := os.Open(real)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	sum, err := hashOf(f)
	if err != nil {
		return nil, nil, err
	}
	host, err := g.dockerLine(c.program, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
	if err != nil {
		return nil, nil, err
	}
	socket, local := strings.CutPrefix(host, "unix://")
	if !local {
		return nil, nil, errors.New("docker is set up to use another computer, where nothing can be checked")
	}
	if err := checkMounts(append(slices.Clone(c.read), c.write...), socket); err != nil {
		return nil, nil, err
	}
	if c.id, err = g.dockerLine(c.program, "image", "inspect", "--format", "{{.Id}}", c.ref); err != nil {
		return nil, nil, fmt.Errorf("the image cannot be found: get it first with docker pull (%w)", err)
	}
	if !imageIDRE.MatchString(c.id) {
		return nil, nil, errors.New("docker gives no ID for the image")
	}
	image := &sbom.Package{Type: "oci", Name: c.ref, Dir: "image:" + c.ref, ImageID: c.id}
	program := &sbom.Package{Type: "program", Name: real, Dir: real, Fingerprint: sum}
	rep := &sbom.Report{Packages: map[string]*sbom.Package{image.Dir: image, program.Dir: program},
		Results: []sbom.Result{{Server: v, Resolved: true, Roots: []string{image.Dir}, Packages: []string{image.Dir, program.Dir}, Notes: sbom.ImageNotes(c.ref)}}}
	return rep, &launch{Launch: &sbom.Launch{Argv: []string{c.program}}, box: c}, nil
}

// checkMounts refuses what Docker, which can run as root, could reach but the
// user could not, and any way to Docker itself.
func checkMounts(l []string, socket string) error {
	sockets := []string{socket, "/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock"}
	for _, s := range sockets {
		if real, err := filepath.EvalSymlinks(s); err == nil {
			sockets = append(sockets, real)
		}
	}
	for _, d := range l {
		st, err := os.Stat(d)
		if err != nil {
			return err
		}
		if s, ok := st.Sys().(*syscall.Stat_t); !ok || int(s.Uid) != os.Getuid() {
			return fmt.Errorf("%s is not yours, so it cannot be mounted", d)
		}
		if !st.IsDir() && !st.Mode().IsRegular() {
			return fmt.Errorf("%s is not a normal file or folder", d)
		}
		for _, s := range sockets {
			if inside(s, d) {
				return fmt.Errorf("%s leads to Docker itself, which can do anything on this computer", d)
			}
		}
	}
	return nil
}

// contents looks into the image. Nothing of it is run.
func (g *guard) contents(c *container) (*sbom.Report, error) {
	if err := os.MkdirAll(g.state, 0o700); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(g.state, ".image-*")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	os.Remove(f.Name()) // it is gone when it is closed
	if err := g.docker(c.program, 10*time.Minute, f, "image", "save", c.id); err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	images, err := sbom.ReadImages(f, st.Size(), true)
	if err != nil {
		return nil, err
	}
	if len(images) != 1 {
		return nil, errors.New("docker saved more than one image")
	}
	v := sbom.Server{Name: c.ref, Command: "docker", Args: slices.Concat([]string{"run"}, c.trace, []string{"sha256:" + images[0].ID}, c.command)}
	return sbom.Scan(sbom.Host(), g.env, []sbom.Server{v}, images...), nil
}

// start is the command that is run in place of the given one.
func (c *container) start(server, name string, net bool) []string {
	network := "none"
	if net {
		network = "bridge"
	}
	return slices.Concat([]string{c.program, "run", "--rm", "--interactive", "--pull=never", "--name=" + name, "--label=" + containerLabel + "=" + server,
		"--network=" + network, "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=1024", "--log-driver=none"},
		c.opts, c.mounts, []string{c.id}, c.command)
}

func (g *guard) containerBox(server string, c *container, p *sbom.Permissions) (*box, error) {
	// The links in the command can lead elsewhere since it was approved.
	if !slices.Equal(c.read, p.Read) || !slices.Equal(c.write, p.Write) || !slices.Equal(c.env, p.Env) {
		return nil, errors.New("its command gives it other folders or variables than those approved")
	}
	// So that the kill switch finds it even if this program is gone.
	mark := g.containerFile(server)
	if err := os.MkdirAll(filepath.Dir(mark), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(mark, []byte(c.program), 0o600); err != nil {
		return nil, err
	}
	b := &box{Name: "agentguard-" + server + "-" + strings.ToLower(rand.Text()[:12]), Env: g.dockerEnv()}
	b.Argv = c.start(server, b.Name, p.Net)
	for _, e := range c.env {
		if v, ok := os.LookupEnv(e); ok && !slices.ContainsFunc(b.Env, func(s string) bool { return strings.HasPrefix(s, e+"=") }) {
			b.Env = append(b.Env, e+"="+v)
		}
	}
	return b, nil
}

func (g *guard) containerFile(server string) string {
	return filepath.Join(g.state, "containers", server)
}

// startContainer needs no sandbox of its own: it starts the user's docker,
// which only passes on what the container reads and writes.
func startContainer(b *box) (*os.Process, error) {
	return os.StartProcess(b.Argv[0], b.Argv, &os.ProcAttr{Env: b.Env, Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}, Sys: &syscall.SysProcAttr{Setpgid: true}})
}

// removeContainer ends one for certain: ending the docker program alone would
// leave it running.
func (g *guard) removeContainer(program, name string) error {
	err := g.docker(program, 15*time.Second, io.Discard, "rm", "--force", "--volumes", name)
	if err != nil && strings.Contains(err.Error(), "No such container") {
		return nil
	}
	return err
}

// stopContainers ends what is left of a server, or of all.
func (g *guard) stopContainers(server string) error {
	marks, err := filepath.EvalSymlinks(filepath.Dir(g.containerFile("x")))
	if err != nil {
		return nil // none was ever started
	}
	ents, err := os.ReadDir(marks)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if server != all && server != e.Name() {
			continue
		}
		program, err := os.ReadFile(g.containerFile(e.Name()))
		if err != nil {
			return err
		}
		ids, err := g.dockerLine(string(program), "ps", "--all", "--quiet", "--no-trunc", "--filter", "label="+containerLabel+"="+e.Name())
		if err != nil {
			return err
		}
		for _, id := range strings.Fields(ids) {
			if err := g.removeContainer(string(program), id); err != nil {
				return err
			}
		}
	}
	return nil
}

func describeContainer(c *container, p *sbom.Permissions) []string {
	out := []string{"see only its own container, and write there until it ends"}
	out = append(out, describe(p)[1:]...)
	out = slices.DeleteFunc(out, func(s string) bool { return s == boxGap && s != "" })
	return append(out, c.notes...)
}

func showImage(w io.Writer, c *container, rep *sbom.Report, err error) {
	fmt.Fprintf(w, "  image %s\n", dialog.Clean(c.id))
	if err != nil {
		fmt.Fprintf(w, "  WARNING: what is in it could not be checked: %s\n", dialog.Clean(err.Error()))
		return
	}
	for _, f := range sbom.NewApprovals().Compare(rep)[0].Findings {
		fmt.Fprintln(w, "  "+dialog.Clean(f))
	}
}
