package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/dialog"
	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

// This is the part of the kill switch for what runs already: servers whose
// packages become known as malware, agents with all they started, and single
// plugins.

var ( // tests change them
	malwareEvery = 10 * time.Minute
	trackEvery   = 3 * time.Second
	patience     = 5 * time.Second // to end by itself; removing a container takes a while
)

const watching = "__watch"

// ---- malware that becomes known later ----

// watchMalware checks again whenever the list has changed, until malware is
// found. Any other error leaves alone what runs: it is tried again later.
func (g *guard) watchMalware(check func() error) <-chan error {
	found := make(chan error, 1)
	go func() {
		checked := ""
		for range time.Tick(malwareEvery) {
			g.refreshMalware(io.Discard)
			now := g.listStamp()
			if now == checked {
				continue
			}
			err := check()
			freeMemory()
			if errors.Is(err, errMalware) {
				found <- err
				return
			}
			if err == nil {
				checked = now
			}
		}
	}()
	return found
}

func (g *guard) listStamp() string {
	s := ""
	for _, eco := range []string{"npm", "PyPI"} {
		if st, err := os.Stat(filepath.Join(g.malwareDir(), eco+".zip")); err == nil {
			s += fmt.Sprintln(eco, st.ModTime().UnixNano(), st.Size())
		}
	}
	return s
}

// ---- agents ----

// procID names one program for certain: numbers alone are used again.
type procID struct {
	PID   int    `json:"pid"`
	Start string `json:"start"`
}

type process struct {
	ID            procID
	parent, group int
	dead          bool // ended, but still listed
}

// running is the file about an agent that runs. The agent is the first one.
type running struct {
	Name  string   `json:"name"`
	Procs []procID `json:"procs"`
}

func (r *running) lives(all map[int]process) bool {
	p := all[r.Procs[0].PID]
	return p.ID == r.Procs[0] && !p.dead
}

// members finds what belongs to an agent: what is known already, what that
// started, and the rest of process groups that one of them began. A program
// whose parent ended is only found through its group, or if it was seen before.
// It returns those that run, and what to remember.
func (r *running) members(all map[int]process) (alive, known []procID) {
	in, leads := map[int]bool{}, map[int]bool{}
	for _, id := range r.Procs {
		p, ok := all[id.PID]
		if ok && p.ID != id {
			continue // another program has this number now
		}
		leads[id.PID] = true
		in[id.PID] = ok && !p.dead
	}
	for more := true; more; {
		more = false
		for pid, p := range all {
			if !in[pid] && !p.dead && pid > 1 && (in[p.parent] || leads[p.group]) {
				in[pid], leads[pid], more = true, true, true
			}
		}
	}
	groups := map[int]bool{}
	for pid, p := range all {
		if in[pid] {
			groups[p.group] = true
			if pid != os.Getpid() {
				alive = append(alive, p.ID)
			}
		}
	}
	for _, id := range r.Procs {
		if !in[id.PID] && leads[id.PID] && groups[id.PID] {
			known = append(known, id)
		}
	}
	known = append(known, alive...)
	// The agent stays the first.
	slices.SortFunc(known, func(a, b procID) int {
		if x, y := a == r.Procs[0], b == r.Procs[0]; x != y {
			return btoi(y) - btoi(x)
		}
		return a.PID - b.PID
	})
	return alive, known
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (g *guard) agentsDir() string { return filepath.Join(g.state, "agents") }

func (r *running) write(file string) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d", file, os.Getpid())
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

func readRunning(file string) (*running, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	r := &running{}
	if err := json.Unmarshal(b, r); err != nil || len(r.Procs) == 0 || slices.ContainsFunc(r.Procs, func(p procID) bool { return p.PID < 2 || p.Start == "" }) {
		return nil, fmt.Errorf("%s is damaged", file)
	}
	return r, nil
}

// keepTrack notes that this program is about to become an agent, and starts
// the watcher. The number of a program stays the same when it becomes another.
func (g *guard) keepTrack(name string) (undo func(), err error) {
	all, err := processes()
	if err != nil {
		return nil, err
	}
	me, ok := all[os.Getpid()]
	if !ok {
		return nil, errors.New("this program is not listed by the system")
	}
	file := filepath.Join(g.agentsDir(), fmt.Sprintf("%d.json", me.ID.PID))
	if err := (&running{name, []procID{me.ID}}).write(file); err != nil {
		return nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer null.Close()
	// Its output leads nowhere: who reads that of the agent would wait for it.
	env := append(slices.DeleteFunc(os.Environ(), func(s string) bool {
		return strings.HasPrefix(s, "HOME=") || strings.HasPrefix(s, "XDG_STATE_HOME=") || strings.HasPrefix(s, "XDG_CONFIG_HOME=")
	}), "HOME="+g.env.Home, "XDG_STATE_HOME="+filepath.Dir(g.state), "XDG_CONFIG_HOME="+filepath.Dir(g.config))
	p, err := os.StartProcess(self, []string{"agentguard", watching, file}, &os.ProcAttr{Env: env, Files: []*os.File{null, null, null}, Sys: &syscall.SysProcAttr{Setpgid: true}})
	if err != nil {
		os.Remove(file)
		return nil, err
	}
	return func() { p.Kill(); p.Wait(); os.Remove(file) }, nil
}

// watch runs beside an agent. It remembers what the agent starts, and ends it
// if one of its add-ons becomes known as malware.
func (g *guard) watch(file string) error {
	r, err := readRunning(file)
	if err != nil {
		return err
	}
	malware := g.watchMalware(func() error {
		rep, err := g.addons()
		if err != nil {
			return err
		}
		if _, err := g.lookUpMalware(rep); err != nil {
			return err
		}
		if _, _, bad := openAddons(sbom.NewApprovals(), rep, agents[r.Name]); bad != "" {
			return fmt.Errorf("%w: %s", errMalware, bad)
		}
		return nil
	})
	tick := time.NewTicker(trackEvery)
	defer tick.Stop()
	for {
		select {
		case err := <-malware:
			g.log(r.Name, "stopped", err.Error())
			end := g.endAgent(file)
			if tty, err2 := os.OpenFile("/dev/tty", os.O_WRONLY, 0); err2 == nil {
				fmt.Fprintf(tty, "\r\nagentguard: %s was ended: %s\r\n", r.Name, dialog.Clean(err.Error()))
				tty.Close()
			}
			return end
		case <-tick.C:
			all, err := processes()
			if err != nil {
				continue
			}
			if _, err := os.Lstat(file); err != nil {
				return nil // somebody ended it
			}
			if !r.lives(all) {
				os.Remove(file)
				return nil
			}
			if _, known := r.members(all); !slices.Equal(known, r.Procs) {
				r.Procs = known
				if err := r.write(file); err != nil {
					g.log(r.Name, "cannot keep track", err.Error())
				}
			}
		}
	}
}

// endAgent ends an agent and what it started.
func (g *guard) endAgent(file string) error {
	r, err := readRunning(file)
	if err != nil {
		return err
	}
	told := map[procID]bool{}
	start := time.Now()
	for {
		all, err := processes()
		if err != nil {
			return err
		}
		alive, known := r.members(all)
		if len(alive) == 0 {
			g.log(r.Name, "ended", "kill switch")
			if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			return nil
		}
		r.Procs = known
		force := time.Since(start) > patience
		if time.Since(start) > patience+3*time.Second {
			r.write(file) // for another try
			return fmt.Errorf("%d programs of it cannot be ended, such as number %d", len(alive), alive[0].PID)
		}
		for _, id := range alive {
			if force {
				syscall.Kill(id.PID, syscall.SIGKILL)
			} else if !told[id] {
				syscall.Kill(id.PID, syscall.SIGTERM)
				syscall.Kill(id.PID, syscall.SIGCONT) // one that is suspended would not notice
				told[id] = true
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// agentFiles lists the agents that run, all of them or those with a name.
func (g *guard) agentFiles(name string) ([]string, error) {
	files, _ := filepath.Glob(filepath.Join(g.agentsDir(), "*.json"))
	procs, err := processes()
	if len(files) == 0 || err != nil {
		return nil, err
	}
	var out []string
	var bad error
	for _, f := range files {
		r, err := readRunning(f)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			bad = err // the others are ended all the same
			continue
		}
		if alive, _ := r.members(procs); len(alive) == 0 {
			os.Remove(f) // the computer was switched off, for example
		} else if name == all || name == r.Name {
			out = append(out, f)
		}
	}
	return out, bad
}

// endAgents ends every running agent with this name, and tells how many.
func (g *guard) endAgents(name string) (int, error) {
	files, bad := g.agentFiles(name)
	for _, f := range files {
		bad = errors.Join(bad, g.endAgent(f))
	}
	return len(files), bad
}

// ---- single plugins ----

// blocked is an add-on whose folder was moved aside.
type blocked struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	From string `json:"from"`
	dir  string // where it is now, with the file info.json next to it
}

func (g *guard) blockedAddons() ([]blocked, error) {
	files, _ := filepath.Glob(filepath.Join(g.state, "blocked", "*", "info.json"))
	var out []blocked
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var x blocked
		if err := json.Unmarshal(b, &x); err != nil || x.Name == "" || !filepath.IsAbs(x.From) {
			return nil, fmt.Errorf("%s is damaged", f)
		}
		x.dir = filepath.Join(filepath.Dir(f), "files")
		if _, err := os.Lstat(x.dir); err != nil {
			continue // moving it did not work
		}
		out = append(out, x)
	}
	return out, nil
}

// stopPlugin takes an add-on away from every agent, also from those that run.
func (g *guard) stopPlugin(name string) error {
	env, err := g.here()
	if err != nil {
		return err
	}
	home, err := filepath.EvalSymlinks(g.env.Home)
	if err != nil {
		return err
	}
	var l []blocked
	for _, a := range sbom.FindAddons(sbom.Host(), env) {
		dir := a.Folder()
		if a.Name != name || dir == "" || slices.ContainsFunc(l, func(x blocked) bool { return x.From == dir }) {
			continue
		}
		if _, err := os.Lstat(dir); err != nil {
			continue
		}
		if !inside(dir, home) || dir == home || inside(g.state, dir) || inside(g.config, dir) {
			return fmt.Errorf("%s cannot be moved away: turn it off in the agent", dir)
		}
		l = append(l, blocked{Kind: a.Kind, Name: a.Name, From: dir})
	}
	if len(l) == 0 {
		return fmt.Errorf("there is no plugin, extension or skill called %s", name)
	}
	for i := range l {
		x := &l[i]
		top := filepath.Join(g.state, "blocked", rand.Text())
		if err := os.MkdirAll(top, 0o700); err != nil {
			return err
		}
		b, _ := json.Marshal(x)
		if err := os.WriteFile(filepath.Join(top, "info.json"), b, 0o600); err != nil {
			return err
		}
		x.dir = filepath.Join(top, "files")
		if err := os.Rename(x.From, x.dir); err != nil {
			os.RemoveAll(top) // holds only info.json
			return fmt.Errorf("it cannot be moved away, so turn it off in the agent: %w", err)
		}
		g.log(name, "stopped", x.Kind)
		fmt.Fprintf(g.out, "%s %s is stopped. Its folder is now %s\n", x.Kind, dialog.Clean(name), dialog.Clean(x.dir))
	}
	n, err := g.endPrograms(l)
	if n > 0 {
		fmt.Fprintf(g.out, "Ended %d running programs of it.\n", n)
	}
	if files, _ := g.agentFiles(all); len(files) > 0 {
		fmt.Fprintln(g.out, "An agent that runs can still have its instructions, hooks and servers that are not in its folder. To be sure, end it too: agentguard stop AGENT, then agentguard resume AGENT")
	}
	fmt.Fprintf(g.out, "To put it back: agentguard resume --plugin %s\n", dialog.Clean(name))
	return err
}

// endPrograms ends what running agents started from the folders, and what that
// started in turn.
func (g *guard) endPrograms(l []blocked) (int, error) {
	files, bad := g.agentFiles(all)
	n := 0
	for _, f := range files {
		r, err := readRunning(f)
		if err != nil {
			continue
		}
		procs, err := processes()
		if err != nil {
			return n, err
		}
		alive, _ := r.members(procs)
		var of []procID
		for _, id := range alive {
			if id == r.Procs[0] { // its folder can be in the agent's own options
				continue
			}
			line := commandLine(id.PID)
			if slices.ContainsFunc(l, func(x blocked) bool {
				_, rest, ok := strings.Cut(line, x.From)
				return ok && (rest == "" || strings.ContainsAny(rest[:1], "/ \"'\n"))
			}) {
				of = append(of, id)
			}
		}
		if len(of) == 0 {
			continue
		}
		file := filepath.Join(g.agentsDir(), "part-"+rand.Text())
		if err := (&running{r.Name, of}).write(file); err != nil {
			return n, err
		}
		n += len(of)
		bad = errors.Join(bad, g.endAgent(file))
	}
	return n, bad
}

func (g *guard) resumePlugin(name string) error {
	l, err := g.blockedAddons()
	if err != nil {
		return err
	}
	l = slices.DeleteFunc(l, func(x blocked) bool { return x.Name != name })
	if len(l) == 0 {
		return fmt.Errorf("no plugin, extension or skill called %s is stopped", name)
	}
	for _, x := range l {
		if _, err := os.Lstat(x.From); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("something else is at %s now: move it away first", x.From)
		}
	}
	err = dialog.Confirm("Let agents use it again?", func(w io.Writer) {
		for _, x := range l {
			fmt.Fprintf(w, "%s %s goes back to %s\n", x.Kind, dialog.Clean(name), dialog.Clean(x.From))
		}
	})
	if err != nil {
		return err
	}
	for _, x := range l {
		if err := os.MkdirAll(filepath.Dir(x.From), 0o700); err != nil {
			return err
		}
		if err := os.Rename(x.dir, x.From); err != nil {
			return err
		}
		os.RemoveAll(filepath.Dir(x.dir)) // holds only info.json
		g.log(name, "resumed", x.Kind)
	}
	return nil
}

// withoutBlocked leaves out what was moved aside, as an agent can still list
// it. It is an error if it is there again, for example after an update.
func (g *guard) withoutBlocked(l []*sbom.Addon) ([]*sbom.Addon, error) {
	off, err := g.blockedAddons()
	if err != nil {
		return nil, err
	}
	var again error
	return slices.DeleteFunc(l, func(a *sbom.Addon) bool {
		if !slices.ContainsFunc(off, func(x blocked) bool { return x.Kind == a.Kind && x.Name == a.Name }) {
			return false
		}
		if _, err := os.Lstat(a.Folder()); err == nil {
			again = fmt.Errorf("%s was stopped, but is there again: agentguard stop --plugin %s", a.Name, a.Name)
		}
		return true
	}), again
}
