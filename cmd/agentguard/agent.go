package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/dialog"
	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

// Programs of agents, and the names their add-ons are listed under.
var agents = map[string]string{
	"claude": "Claude Code", "codex": "Codex", "gemini": "Gemini CLI", "cursor": "Cursor", "cursor-agent": "Cursor", "copilot": "GitHub Copilot", "opencode": "OpenCode",
}

var execAgent = syscall.Exec // a test replaces it

// startAgent checks what an agent would load, and then becomes that agent.
func (g *guard) startAgent(argv []string, osv string) (int, error) {
	name := filepath.Base(argv[0])
	agent := agents[name]
	if agent == "" {
		return 0, fmt.Errorf("%s is not an agent whose add-ons are known", name)
	}
	refuse := func(why string) (int, error) {
		g.log(name, "refused", why)
		fmt.Fprintf(os.Stderr, "agentguard: %s was not started: %s\n", name, dialog.Clean(why))
		return 3, nil
	}
	program, err := g.find(argv[0])
	if err != nil {
		return 0, err
	}
	if g.stopped(name) {
		return refuse("it is stopped (agentguard resume)")
	}
	a, err := dialog.Read(g.approvals())
	if err != nil {
		return refuse(err.Error())
	}
	g.refreshMalware(os.Stderr)
	rep, err := g.addons()
	if err != nil {
		return refuse(err.Error())
	}
	notes, err := g.lookUpMalware(rep)
	if err != nil {
		return refuse(err.Error())
	}
	for _, n := range notes {
		fmt.Fprintf(os.Stderr, "agentguard: %s\n", dialog.Clean(n))
	}
	if osv != "" {
		known := rep.Vulnerabilities
		if st, err := os.Stat(osv); err != nil || !st.IsDir() {
			return refuse("the folder for --osv does not exist")
		}
		err = checkOSV(rep, osv)
		rep.Vulnerabilities = append(rep.Vulnerabilities, known...)
	}
	if err != nil {
		return refuse(err.Error())
	}
	open, memory, bad := openAddons(a, rep, agent)
	if bad != "" {
		return refuse(bad)
	}
	if len(open) > 0 {
		rep.CheckCode()
		open, _, _ = openAddons(a, rep, agent) // with what that found
		err := dialog.Confirm(fmt.Sprintf("Approve these %d as they are now, and start %s?", len(open), name), func(w io.Writer) {
			fmt.Fprintf(w, "%s would load these, which are new or changed:\n", agent)
			for _, s := range open {
				dialog.ShowStatus(w, s, false)
				g.showAddonUpdate(w, a, s)
			}
		})
		if err != nil {
			for _, s := range open {
				dialog.ShowStatus(os.Stderr, s, false)
			}
			return refuse(fmt.Sprintf("%d of its add-ons are new or changed: %s", len(open), err))
		}
		lock, err := g.lockStore()
		if err != nil {
			return refuse(err.Error())
		}
		defer lock.Close() // starting the agent closes it as well
		before := map[string]*version{}
		for _, s := range open {
			before[s.Key] = g.approvedCopy(a, s.Key)
		}
		if err := a.Approve(open, time.Now()); err != nil {
			return refuse(err.Error())
		}
		keep := g.copyAddons(a, open)
		b, err := g.signed(a)
		if err != nil {
			return refuse(err.Error())
		}
		// Were they changed while the question was on the screen?
		if rep, err = g.addons(); err != nil {
			return refuse(err.Error())
		}
		if l, _, _ := openAddons(a, rep, agent); len(l) > 0 {
			return refuse(l[0].Name + " changed in the meantime, so nothing was approved")
		}
		if err := dialog.Save(g.approvals(), b); err != nil {
			return refuse(err.Error())
		}
		g.log(name, "approved", fmt.Sprintf("%d add-ons", len(open)))
		if err := keep(before); err != nil {
			fmt.Fprintf(os.Stderr, "agentguard: note: not every copy is kept: %s\n", dialog.Clean(err.Error()))
		}
	}
	if memory > 0 {
		fmt.Fprintf(os.Stderr, "agentguard: note: %d files with the agent's own memory are not checked\n", memory)
	}
	undo, err := g.keepTrack(name)
	if err != nil {
		return refuse("the kill switch would not find it: " + err.Error())
	}
	if g.stopped(name) { // in the meantime, when it was not yet known to run
		undo()
		return refuse("it is stopped (agentguard resume)")
	}
	g.log(name, "started", "")
	if err := execAgent(program, argv, os.Environ()); err != nil {
		undo()
		return 0, err
	}
	return 0, nil
}

// here is the environment with the current folder as the project.
func (g *guard) here() (sbom.Env, error) {
	env := g.env
	cwd, err := os.Getwd()
	if err != nil {
		return env, err
	}
	env.Project, err = filepath.EvalSymlinks(cwd)
	return env, err
}

func (g *guard) addons() (*sbom.Report, error) {
	env, err := g.here()
	if err != nil {
		return nil, err
	}
	l, err := g.withoutBlocked(sbom.FindAddons(sbom.Host(), env))
	if err != nil {
		return nil, err
	}
	return sbom.ScanAddons(sbom.Host(), env, l, nil), nil
}

// openAddons returns what an agent uses that is not approved. An agent
// changes its memory all the time, so that is only named.
func openAddons(a *sbom.Approvals, rep *sbom.Report, agent string) (open []sbom.Status, memory int, bad string) {
	own := map[string]bool{}
	for _, x := range rep.Addons {
		if x.Kind == "instructions" && filepath.Base(x.Package.Dir) == "MEMORY.md" && slices.ContainsFunc(x.Notes, func(n string) bool { return strings.HasPrefix(n, "written by the agent itself") }) {
			own[x.Name] = true
		}
	}
	for _, s := range a.Compare(rep) {
		// Some files are read by several agents, which are not named one by one.
		if !slices.ContainsFunc(s.Agents, func(n string) bool { return n == agent || strings.HasPrefix(n, "agents that read ") }) {
			continue
		}
		switch {
		case len(s.Malware) > 0:
			bad = fmt.Sprintf("%s contains known malware (%s)", s.Name, strings.Join(s.Malware, ", "))
			for _, r := range rep.Results {
				if v := r.Server; v.Addon != "" && s.Key == "server:"+v.ID {
					bad = fmt.Sprintf("the add-on %s contains known malware (%s). To take it away: agentguard stop --plugin %s", v.Addon, strings.Join(s.Malware, ", "), v.Addon)
				}
			}
		case s.State == "approved":
		case s.Kind == "instructions" && own[s.Name]:
			memory++
		default:
			open = append(open, s)
		}
	}
	return open, memory, bad
}
