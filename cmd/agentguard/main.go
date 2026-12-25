// Command agentguard starts an MCP server only if it is exactly what the user
// approved, and keeps it in a sandbox.
package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/dialog"
	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

const usage = `agentguard: start MCP servers only as you approved them, in a sandbox

Usage:
  agentguard approve [options] NAME -- COMMAND ARGS...
  agentguard run NAME -- COMMAND ARGS...
  agentguard stop NAME | AGENT | --all | --plugin PLUGIN
  agentguard resume NAME | AGENT | --all | --plugin PLUGIN
  agentguard versions NAME
  agentguard diff NAME [NUMBER] [-- COMMAND ARGS...]
  agentguard rollback NAME [NUMBER]
  agentguard versions | diff | rollback --plugin PLUGIN | --file FILE [NUMBER]
  agentguard start [--osv DIR] AGENT ARGS...
  agentguard update [--all]
  agentguard protect [KEY]

  approve   show what the command would start and ask you to accept it
  run       check that nothing has changed since, then start it. Put this into
            the agent's settings in place of the command
  stop      end it if it is running, and do not let it start again. An agent, such
            as claude, is ended with all it started. A plugin, extension or
            skill is moved aside
  resume    let it start again
  versions  list the approved versions of which a copy is kept
  diff      show the lines that changed since a version: in its folders, or in
            what the command would start now
  rollback  put a version back as it was, by default the one approved last. What
            it replaces is moved aside, not deleted
  start     start an agent, such as claude, only if its plugins, hooks, skills and
            instruction files are as you approved them. It asks about others
  update    get the list of known malware, which every start is checked against.
            The first time this is a large download, later only what changed;
            starts then keep it up to date themselves. --all gets it all again
  protect   sign the approvals, so that no other program can change them. It makes
            a key with a passphrase, or uses the SSH key you name (ed25519)

Options of approve. Without any, a server can read its own files and the
system's, write to a folder of its own, and has no network:
  --net         let it use the network
  --read DIR    let it read this folder or file (repeatable)
  --write DIR   let it read and change this folder (repeatable)
  --env NAME    pass on this environment variable (repeatable)
  --osv DIR     look for known vulnerabilities as well (see agentsbom)
  --offline     do not ask npm and PyPI who published its packages
`

var (
	errUsage = errors.New("usage")
	nameRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	envRE    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

const (
	all     = "_all"    // no server can be called this
	pycache = "pycache" // in the folder of a server: what Python compiled
)

type guard struct {
	env    sbom.Env
	config string // folder of the approvals and the kill switch
	state  string // folder for the log and what servers write
	out    io.Writer
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == boxed {
		fail(enterBox()) // returns only if it failed
	}
	home, err := os.UserHomeDir()
	if err != nil {
		fail(err)
	}
	g := &guard{out: os.Stdout, state: os.Getenv("XDG_STATE_HOME")}
	g.env = sbom.NewEnv(home, os.Getenv)
	g.config = filepath.Dir(dialog.Path(os.Getenv("XDG_CONFIG_HOME"), home))
	if g.state == "" {
		g.state = filepath.Join(home, ".local", "state")
	}
	g.state = filepath.Join(g.state, "agentsbom")
	code, err := g.do(os.Args[1:])
	if err != nil {
		fail(err)
	}
	os.Exit(code)
}

func fail(err error) {
	if errors.Is(err, errUsage) {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	fmt.Fprintln(os.Stderr, "agentguard:", dialog.Clean(err.Error()))
	os.Exit(1)
}

func (g *guard) do(args []string) (int, error) {
	if len(args) == 0 {
		return 0, errUsage
	}
	switch args[0] {
	case "approve", "run":
		f := flag.NewFlagSet("", flag.ContinueOnError)
		f.SetOutput(io.Discard)
		p, osv, offline := &sbom.Permissions{}, "", false
		if args[0] == "approve" {
			f.BoolVar(&p.Net, "net", false, "")
			f.StringVar(&osv, "osv", "", "")
			f.BoolVar(&offline, "offline", false, "")
			list := func(name string, l *[]string) {
				f.Func(name, "", func(s string) error { *l = append(*l, s); return nil })
			}
			list("read", &p.Read)
			list("write", &p.Write)
			list("env", &p.Env)
		}
		if f.Parse(args[1:]) != nil || f.NArg() < 3 || f.Arg(1) != "--" || !nameRE.MatchString(f.Arg(0)) {
			return 0, errUsage
		}
		if args[0] == "approve" {
			return 0, g.approve(f.Arg(0), f.Args()[2:], p, osv, offline)
		}
		return g.run(f.Arg(0), f.Args()[2:])
	case watching:
		if len(args) != 2 {
			return 0, errUsage
		}
		return 0, g.watch(args[1])
	case "stop", "resume":
		if len(args) == 3 && args[1] == "--plugin" && args[2] != "" {
			if args[0] == "stop" {
				return 0, g.stopPlugin(args[2])
			}
			return 0, g.resumePlugin(args[2])
		}
		if len(args) != 2 || args[1] != "--all" && !nameRE.MatchString(args[1]) {
			return 0, errUsage
		}
		return 0, g.kill(args[1], args[0] == "stop")
	case "start":
		f, osv := flag.NewFlagSet("", flag.ContinueOnError), ""
		f.SetOutput(io.Discard)
		f.StringVar(&osv, "osv", "", "")
		if f.Parse(args[1:]) != nil || f.NArg() == 0 {
			return 0, errUsage
		}
		return g.startAgent(f.Args(), osv)
	case "update":
		if len(args) > 2 || len(args) == 2 && args[1] != "--all" {
			return 0, errUsage
		}
		return 0, g.updateMalware(len(args) == 2)
	case "protect":
		if len(args) > 2 {
			return 0, errUsage
		}
		return 0, g.protect(strings.Join(args[1:], ""))
	case "versions", "diff", "rollback":
		if len(args) > 2 && (args[1] == "--plugin" || args[1] == "--file") {
			return 0, g.addonCommand(args[0], args[2], args[3:])
		}
		if len(args) < 2 || !nameRE.MatchString(args[1]) {
			return 0, errUsage
		}
		name, rest, number := args[1], args[2:], 0
		if len(rest) > 0 && args[0] != "versions" {
			if n, err := strconv.Atoi(rest[0]); err == nil && n > 0 {
				number, rest = n, rest[1:]
			}
		}
		if args[0] == "diff" && len(rest) > 1 && rest[0] == "--" {
			return 0, g.diff(name, number, rest[1:])
		}
		switch {
		case len(rest) > 0:
			return 0, errUsage
		case args[0] == "versions":
			l, a, err := g.kept(name)
			if err != nil {
				return 0, err
			}
			g.listVersions(l, a)
			return 0, nil
		case args[0] == "diff":
			return 0, g.diff(name, number, nil)
		}
		return 0, g.rollback(name, number)
	}
	return 0, errUsage
}

// plan looks at what a command would start.
func (g *guard) plan(name string, argv []string) (*sbom.Report, *launch, error) {
	cwd, _ := os.Getwd()
	v := sbom.Server{ID: "launch/" + name, Name: name, Command: argv[0], Args: argv[1:], Cwd: cwd, AnyCwd: true}
	if isDocker(argv) {
		return g.planContainer(v)
	}
	rep, l, err := sbom.PlanLaunch(sbom.Host(), g.env, v)
	return rep, &launch{Launch: l}, err
}

// launch is how a server is started: in the sandbox, or in a container.
type launch struct {
	*sbom.Launch
	box *container
}

// examine also compares it with the approval.
func (g *guard) examine(name string, argv []string) (*sbom.Report, *launch, *sbom.Approvals, *sbom.Status, error) {
	rep, l, err := g.plan(name, argv)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	a, err := dialog.Read(g.approvals())
	if err != nil {
		return nil, nil, nil, nil, err
	}
	s := &a.Compare(rep)[0]
	if len(s.Unsure) > 0 {
		return nil, nil, nil, nil, errors.New("not everything it consists of can be checked: " + strings.Join(s.Unsure, "; "))
	}
	return rep, l, a, s, nil
}

func (g *guard) approvals() string { return filepath.Join(g.config, "approvals.json") }

func (g *guard) approve(name string, argv []string, p *sbom.Permissions, osv string, offline bool) error {
	if !offline {
		g.refreshMalware(os.Stderr)
	}
	rep, l, _, _, err := g.examine(name, argv)
	if err != nil {
		return err
	}
	inner := rep // the report about its code
	var imageErr error
	if c := l.box; c != nil {
		if len(p.Read)+len(p.Write)+len(p.Env) > 0 {
			return errors.New("give folders and variables of a container in the docker command (-v, -e)")
		}
		p.Read, p.Write, p.Env = c.read, c.write, c.env
		if inner, imageErr = g.contents(c); imageErr != nil {
			inner = &sbom.Report{Results: make([]sbom.Result, 1)}
		}
	}
	if err := g.checkPermissions(p, l); err != nil {
		return err
	}
	notes, err := g.checkMalware(inner)
	if err != nil {
		return fmt.Errorf("%s cannot be approved: %w", name, err)
	}
	if osv != "" {
		if err := checkOSV(inner, osv); err != nil {
			return err
		}
	}
	inner.CheckCode()
	a, err := dialog.Read(g.approvals())
	if err != nil {
		return err
	}
	s := a.Compare(rep)[0]
	if l.box != nil && imageErr == nil {
		s.Malware = sbom.NewApprovals().Compare(inner)[0].Malware
	}
	if len(s.Malware) > 0 {
		return fmt.Errorf("%s contains known malware (%s) and cannot be approved", name, strings.Join(s.Malware, ", "))
	}
	s.Allow = p
	v := &version{Key: s.Key, Programs: map[string]string{}}
	if r := rep.Results[0]; len(r.Roots) > 0 {
		v.Main, v.Label = r.Roots[0], rep.Packages[r.Roots[0]].Label()
	} else {
		v.Label = l.Argv[0]
	}
	l0, keepErr := g.versions(name)
	if keepErr == nil {
		l0, keepErr = signedOnly(l0, a)
	}
	before := current(l0, a)
	var known map[string][]string
	if o := a.Items[s.Key]; o != nil {
		known = o.Publishers
	}
	pub := &publishers{lines: []string{"who published its packages is not checked (--offline)"}, known: known}
	if !offline {
		root := v.Main
		if l.box != nil {
			root = "" // its files are in the image
		}
		pub = g.lookUpPublishers(inner, root, known)
	}
	err = dialog.Confirm("Let this start as it is now?", func(w io.Writer) {
		dialog.ShowStatus(w, s, true)
		if l.box != nil {
			showImage(w, l.box, inner, imageErr)
		} else if s.State == "changed" {
			g.showUpdate(w, before, l.Folders, v.Main, "agentguard diff NAME -- COMMAND")
		}
		strong, files := 0, map[string]bool{}
		for _, f := range inner.Code {
			if f.Strong && !files[f.Dir+f.File+f.What] {
				strong++
				files[f.Dir+f.File+f.What] = true
			}
		}
		fmt.Fprintf(w, "  read %d code files: %d warnings", inner.CodeChecked.Files, strong)
		if n := len(inner.CodeChecked.Gaps); n > 0 {
			fmt.Fprintf(w, "; %d packages have parts it cannot read, such as compiled files", n)
		}
		fmt.Fprintln(w, "\n  (this only finds known tricks, so no warning does not mean harmless)")
		fmt.Fprintf(w, "  %d packages and programs\n", len(inner.Results[0].Packages))
		fmt.Fprintf(w, "  it starts: %s\n", dialog.Clean(l.Argv[0]))
		for _, n := range append(pub.lines, notes...) {
			fmt.Fprintln(w, "  "+dialog.Clean(n))
		}
		if c := inner.Checked; c == nil {
			fmt.Fprintln(w, "  not checked for known vulnerabilities: add --osv for that")
		} else {
			n := map[string]int{}
			for _, v := range inner.Vulnerabilities {
				n[v.Severity]++
			}
			fmt.Fprintf(w, "  known vulnerabilities: %d critical, %d high, %d others; no known malware\n", n["critical"], n["high"], len(inner.Vulnerabilities)-n["critical"]-n["high"])
			for _, x := range c.Gaps {
				fmt.Fprintln(w, "  gap: "+dialog.Clean(x))
			}
		}
		fmt.Fprintln(w, "\nIt will be allowed to:")
		can := describe(p)
		if l.box != nil {
			can = describeContainer(l.box, p)
		}
		for _, line := range can {
			fmt.Fprintln(w, "  "+dialog.Clean(line))
		}
	})
	if err != nil {
		return err
	}
	if err := a.Approve([]sbom.Status{s}, time.Now()); err != nil {
		return err
	}
	a.Items[s.Key].Publishers = pub.known
	lock, err := g.lockStore()
	if err != nil {
		return err
	}
	defer lock.Close()
	if keepErr == nil {
		v.Folders, keepErr = g.copyFiles(l.Launch)
	}
	if l.box != nil {
		keepErr = errors.New("Docker keeps images itself, until you remove them")
	}
	var entry []byte
	if keepErr == nil {
		v.Approval = a.Items[s.Key]
		for _, d := range rep.Results[0].Packages {
			if p := rep.Packages[d]; p.Type == "program" && !slices.ContainsFunc(l.Folders, func(f sbom.Folder) bool { return filepath.Join(f.Dir, f.File) == d }) {
				v.Programs[d] = p.Fingerprint
			}
		}
		if entry, keepErr = g.number(name, v); keepErr == nil {
			a.Keep(v.sum)
		}
	}
	b, err := g.signed(a)
	if err != nil {
		return err
	}
	// Were the files changed while the question was on the screen, or while
	// they were copied? Only what was shown is approved.
	rep2, _, err := g.plan(name, argv)
	if err != nil {
		return err
	}
	if now := a.Compare(rep2)[0]; now.State != "approved" || len(now.Unsure) > 0 {
		return errors.New("its files changed in the meantime, so nothing was approved: look at it again")
	}
	if l.box != nil && imageErr == nil {
		if err := g.keepImage(l.box.id, inner); err != nil {
			return err
		}
	}
	if err := dialog.Save(g.approvals(), b); err != nil {
		return err
	}
	if keepErr == nil {
		keepErr = cmp.Or(g.save(name, v, before, entry), g.tidy())
	}
	// What the last version left there must not become part of this one.
	if err := os.RemoveAll(filepath.Join(g.state, "servers", name, pycache)); err != nil {
		return err
	}
	g.log(name, "approved", "")
	fmt.Fprintf(g.out, "%s is approved. In the agent's settings, start it with:\n  agentguard run %s -- %s ...\n", name, name, dialog.Clean(argv[0]))
	if keepErr != nil {
		fmt.Fprintf(g.out, "No copy of it is kept, so you cannot go back to it later: %s\n", dialog.Clean(keepErr.Error()))
	} else {
		fmt.Fprintf(g.out, "A copy is kept as version %d.\n", v.Number)
	}
	return nil
}

func checkOSV(rep *sbom.Report, dir string) error {
	var open []*os.File
	defer func() {
		for _, f := range open {
			f.Close()
		}
	}()
	return rep.CheckVulnerabilities(func(name string) (io.ReaderAt, int64, error) {
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			return nil, 0, err
		}
		open = append(open, f)
		st, err := f.Stat()
		if err != nil {
			return nil, 0, err
		}
		return f, st.Size(), nil
	})
}

func describe(p *sbom.Permissions) []string {
	out := []string{"read its own files and those of the system, and write to a folder of its own"}
	if p.Net {
		out = append(out, "USE THE NETWORK: it can send out everything it can read, and reach programs on this computer")
	} else {
		out = append(out, "use no network")
	}
	if boxGap != "" {
		out = append(out, boxGap)
	}
	for _, d := range p.Read {
		out = append(out, "read "+d)
	}
	for _, d := range p.Write {
		out = append(out, "read and CHANGE "+d)
	}
	for _, e := range p.Env {
		out = append(out, "see the environment variable "+e)
	}
	return out
}

// checkPermissions makes paths absolute, and refuses those that would let a
// server out of the sandbox.
func (g *guard) checkPermissions(p *sbom.Permissions, l *launch) error {
	home, err := filepath.EvalSymlinks(g.env.Home)
	if err != nil {
		return err
	}
	for i, list := range []*[]string{&p.Read, &p.Write} {
		for j, d := range *list {
			abs, err := filepath.Abs(d)
			if err != nil {
				return err
			}
			real, err := filepath.EvalSymlinks(abs)
			if err != nil {
				return fmt.Errorf("%s does not exist or cannot be read", d)
			}
			if inside(home, real) {
				return fmt.Errorf("%s is your whole home folder or more: name the folders it needs", d)
			}
			(*list)[j] = real
			if i == 0 {
				continue
			}
			for _, own := range []string{g.config, g.state} {
				if r, err := filepath.EvalSymlinks(own); err == nil {
					own = r
				}
				if inside(own, real) || inside(real, own) {
					return fmt.Errorf("%s holds agentguard's own files", d)
				}
			}
			for _, r := range l.Read {
				if inside(r, real) || inside(real, r) {
					return fmt.Errorf("%s holds the server's own program, which it must not be able to change", d)
				}
			}
		}
	}
	for _, e := range p.Env {
		if !envRE.MatchString(e) {
			return fmt.Errorf("%q is not the name of an environment variable (give the name only, never the value)", e)
		}
		if loadsCode(e) {
			return fmt.Errorf("%s can make a program load other code than what was checked", e)
		}
	}
	return nil
}

func loadsCode(name string) bool {
	return strings.HasPrefix(name, "LD_") || strings.HasPrefix(name, "DYLD_") || strings.HasPrefix(name, "PYTHON") || strings.HasPrefix(name, "BASH_FUNC") ||
		slices.Contains([]string{"NODE_OPTIONS", "NODE_PATH", "NODE_REPL_EXTERNAL_MODULE", "BASH_ENV", "ENV", "PATH", "HOME", "TMPDIR", "PERL5OPT", "PERL5LIB", "RUBYOPT", "RUBYLIB", "GCONV_PATH"}, name)
}

func (g *guard) run(name string, argv []string) (int, error) {
	refuse := func(why string) (int, error) {
		g.log(name, "refused", why)
		fmt.Fprintf(os.Stderr, "agentguard: %s was not started: %s\n", name, dialog.Clean(why))
		return 3, nil
	}
	if os.Geteuid() == 0 {
		return refuse("servers are not started as root")
	}
	// Held as long as it runs, so that a rollback can wait for its end.
	lock, err := g.lock(name, syscall.LOCK_SH|syscall.LOCK_NB)
	if err != nil {
		return refuse("a rollback is going on (" + err.Error() + ")")
	}
	defer lock.Close()
	if g.stopped(name) {
		return refuse("it is stopped (agentguard resume)")
	}
	g.refreshMalware(os.Stderr) // before the files are looked at, as it can take a while
	rep, l, _, s, err := g.examine(name, argv)
	if err != nil {
		return refuse(err.Error())
	}
	if s.State != "approved" || s.Allow == nil {
		dialog.ShowStatus(os.Stderr, *s, false)
		return refuse("it is " + s.State + ". Look at it with: agentguard approve " + name)
	}
	// The file can have been edited since: check again.
	if err := g.checkPermissions(s.Allow, l); err != nil {
		return refuse(err.Error())
	}
	// What was harmless as far as anyone knew can be known malware today.
	var notes []string
	check := func() (err error) {
		if l.box != nil {
			notes, err = g.checkImage(l.box.id)
		} else {
			notes, err = g.checkMalware(rep)
		}
		return err
	}
	err = check()
	if err != nil {
		return refuse(err.Error())
	}
	for _, n := range notes {
		fmt.Fprintf(os.Stderr, "agentguard: %s: %s\n", name, dialog.Clean(n))
	}
	var b *box
	if l.box != nil {
		b, err = g.containerBox(name, l.box, s.Allow)
	} else {
		b, err = g.box(name, l.Launch, s.Allow)
	}
	if err != nil {
		return refuse(err.Error())
	}
	freeMemory() // this program stays as long as the server does
	return g.supervise(name, b, g.watchMalware(check))
}

// box is everything the sandbox needs to know.
type box struct {
	Argv  []string
	Env   []string
	Cwd   string
	Net   bool
	Read  []string
	Write []string
	Name  string // of a container: there Docker is the sandbox
}

func (g *guard) box(name string, l *sbom.Launch, p *sbom.Permissions) (*box, error) {
	own := filepath.Join(g.state, "servers", name)
	for _, d := range []string{own, filepath.Join(own, "tmp")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	own, err := filepath.EvalSymlinks(own)
	if err != nil {
		return nil, err
	}
	b := &box{Argv: l.Argv, Cwd: l.Cwd, Net: p.Net, Read: append(slices.Clone(l.Read), p.Read...), Write: append([]string{own}, p.Write...)}
	if b.Cwd == "" {
		b.Cwd, _ = os.Getwd()
	}
	if real, err := filepath.EvalSymlinks(b.Cwd); err != nil || !b.sees(real) && !relative(l.Argv, real) {
		b.Cwd = own // it could do nothing there, and on macOS would fail
	}
	// The agent's own keys are in its environment. A server gets none but
	// those it was given.
	b.Env = []string{"HOME=" + own, "TMPDIR=" + filepath.Join(own, "tmp"), "PATH=" + g.env.Path, "PYTHONNOUSERSITE=1", "PYTHONPYCACHEPREFIX=" + filepath.Join(own, pycache)}
	if isModule(l.Argv) { // else Python looks in the current folder first
		b.Env = append(b.Env, "PYTHONSAFEPATH=1")
	}
	// Python prefers compiled files next to the source, which nobody checks.
	// As an option this also holds if Python is told to ignore variables.
	if sbom.IsPython(l.Argv[0]) {
		b.Argv = slices.Concat(l.Argv[:1], []string{"-X", "pycache_prefix=" + filepath.Join(own, pycache)}, l.Argv[1:])
	}
	for _, e := range append([]string{"LANG", "LC_ALL", "LC_CTYPE", "TZ", "TERM", "USER", "LOGNAME"}, p.Env...) {
		if v, ok := os.LookupEnv(e); ok {
			b.Env = append(b.Env, e+"="+v)
		}
	}
	return b, nil
}

func inside(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

func (b *box) sees(p string) bool {
	return slices.ContainsFunc(append(slices.Clone(b.Read), b.Write...), func(d string) bool { return inside(p, d) })
}

// relative reports whether an argument is a file as seen from folder cwd.
func relative(argv []string, cwd string) bool {
	return slices.ContainsFunc(argv[1:], func(a string) bool {
		if a == "" || a[0] == '-' || filepath.IsAbs(a) {
			return false
		}
		_, err := os.Stat(filepath.Join(cwd, a))
		return err == nil
	})
}

// isModule reports whether this is "python -m".
func isModule(argv []string) bool {
	if !sbom.IsPython(argv[0]) {
		return false
	}
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		if a == "-X" || a == "-W" {
			i++
			continue
		}
		if !strings.HasPrefix(a, "-") {
			return false
		}
		if !strings.HasPrefix(a, "--") && strings.HasSuffix(a, "m") {
			return true
		}
	}
	return false
}

// keepFiles makes sure that files the agent left open do not reach the server.
func keepFiles() error {
	ents, err := os.ReadDir("/dev/fd")
	if err != nil {
		return err
	}
	for _, e := range ents {
		if fd, err := strconv.Atoi(e.Name()); err == nil && fd > 2 {
			syscall.CloseOnExec(fd)
		}
	}
	return nil
}

func (g *guard) supervise(name string, b *box, malware <-chan error) (int, error) {
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	err := keepFiles()
	var p *os.Process
	if err == nil {
		if b.Name != "" {
			p, err = startContainer(b)
			defer func() {
				if err := g.removeContainer(b.Argv[0], b.Name); err != nil {
					g.log(name, "may still run", err.Error())
					fmt.Fprintf(os.Stderr, "agentguard: %s may still run: %s\n", name, dialog.Clean(err.Error()))
				}
			}()
		} else {
			p, err = startBox(b)
		}
	}
	if err != nil {
		g.log(name, "refused", err.Error())
		return 0, err
	}
	g.log(name, "started", "")
	done := make(chan *os.ProcessState, 1)
	go func() {
		st, _ := p.Wait()
		done <- st
	}()
	// It leads a process group, so this reaches what it started as well.
	tell := func(s syscall.Signal) { syscall.Kill(-p.Pid, s) }
	end := func(why string) (int, error) {
		tell(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		tell(syscall.SIGKILL)
		g.log(name, "ended", why)
		return 4, nil
	}
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case st := <-done:
			tell(syscall.SIGKILL) // nothing of it stays behind
			code := 1
			if st != nil {
				if code = st.ExitCode(); code < 0 {
					code = 1
				}
			}
			g.log(name, "ended", fmt.Sprintf("exit code %d", code))
			return code, nil
		case s := <-signals:
			return end(s.String())
		case err := <-malware:
			fmt.Fprintf(os.Stderr, "agentguard: %s was stopped: %s\n", name, dialog.Clean(err.Error()))
			return end(err.Error())
		case <-tick.C:
			if g.stopped(name) {
				fmt.Fprintf(os.Stderr, "agentguard: %s was stopped\n", name)
				return end("kill switch")
			}
		}
	}
}

// ---- kill switch ----

func (g *guard) stopped(name string) bool {
	for _, n := range []string{all, name} {
		// Any other answer than "there is no such file" counts as stopped.
		if _, err := os.Lstat(g.stopFile(n)); !errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}
	return false
}

func (g *guard) mark(name string) error {
	if err := os.MkdirAll(filepath.Dir(g.stopFile(name)), 0o700); err != nil {
		return err
	}
	return os.WriteFile(g.stopFile(name), nil, 0o600)
}

func (g *guard) kill(name string, stop bool) error {
	what, file := name, name
	if name == "--all" {
		what, file = "every server and agent", all
	}
	file = g.stopFile(file)
	if stop {
		if err := g.mark(filepath.Base(file)); err != nil {
			return err
		}
		g.log(what, "stopped", "")
		n, agentErr := g.endAgents(filepath.Base(file))
		if n > 0 {
			fmt.Fprintf(g.out, "%d running agents ended.\n", n)
		}
		if err := g.stopContainers(filepath.Base(file)); err != nil {
			return errors.Join(agentErr, fmt.Errorf("%s will not start again, but a container may still run: %w", what, err))
		}
		if agentErr != nil {
			return fmt.Errorf("%s will not start again, but an agent may still run: %w", what, agentErr)
		}
		fmt.Fprintf(g.out, "%s is stopped and will not start again until: agentguard resume %s\n", what, name)
		return nil
	}
	err := dialog.Confirm("Let "+what+" start again?", func(io.Writer) {})
	if err != nil {
		return err
	}
	if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	g.log(what, "resumed", "")
	return nil
}

// log adds a line to launch.log. It never holds arguments or values.
func (g *guard) log(name, event, detail string) {
	if os.MkdirAll(g.state, 0o700) != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(g.state, "launch.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	json.NewEncoder(f).Encode(struct {
		Time   time.Time `json:"time"`
		Server string    `json:"server"`
		Event  string    `json:"event"`
		Detail string    `json:"detail,omitempty"`
	}{time.Now().UTC(), name, event, dialog.Clean(detail)})
}
