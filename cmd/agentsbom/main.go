// Command agentsbom lists the packages behind the MCP servers of AI
// agents. It only reads files and never uses the network.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/dialog"
	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

const usage = `agentsbom: what your AI agents are made of

Usage:
  thrianta inventory export | agentsbom --inventory - [--for NAME] [--packages | --json]
  agentsbom [--packages | --json] DIR...
  agentsbom [--packages | --json] --image FILE
  agentsbom [--packages | --json] --addons [--for NAME]

  --inventory FILE   MCP servers from a Thrianta inventory ("-": standard input)
  DIR                examine an installed server in this folder instead
  --image FILE       a container image, from "docker save -o FILE IMAGE"
                     (repeatable; with --inventory, for the servers that use it)
  --addons           also what extends or steers the agents in your home folder:
                     plugins and the servers they bring, desktop extensions,
                     skills, instruction files, commands, subagents, and
                     settings that run programs, and local models
  --hash-models      with --addons: check large model files too (slow)
  --osv DIR          check the packages against the OSV databases in this folder
                     (npm.zip, PyPI.zip, ...; the README says how to get them)
  --code             read the code of all packages for what attacks do
  --approve          accept what is shown as it is now. You have to confirm
                     that in a terminal
  --check            compare with what you approved. Exit code 3: something is
                     new or changed, or known malware
  --approvals FILE   where approvals are kept
                     (default: ~/.config/agentsbom/approvals.json)
  --for NAME         only this agent, server or add-on
  --packages         list every package
  --json             CycloneDX 1.6 JSON

It only reads files, except for the approvals: no server is started and the
network is not used.
`

func main() {
	home, _ := os.UserHomeDir()
	env := sbom.Env{Home: home, Path: os.Getenv("PATH"), NpmCache: os.Getenv("npm_config_cache"),
		UVCache: os.Getenv("UV_CACHE_DIR"), UVTools: os.Getenv("UV_TOOL_DIR")}
	env.ClaudeDir, env.ClaudePlugins, env.Config = os.Getenv("CLAUDE_CONFIG_DIR"), os.Getenv("CLAUDE_CODE_PLUGIN_CACHE_DIR"), os.Getenv("XDG_CONFIG_HOME")
	env.OllamaModels, env.HuggingFace = os.Getenv("OLLAMA_MODELS"), os.Getenv("HF_HUB_CACHE")
	if d := os.Getenv("HF_HOME"); env.HuggingFace == "" && d != "" {
		env.HuggingFace = filepath.Join(d, "hub")
	}
	if d := os.Getenv("XDG_CACHE_HOME"); env.UVCache == "" && d != "" {
		env.UVCache = filepath.Join(d, "uv")
	}
	if d := os.Getenv("XDG_DATA_HOME"); env.UVTools == "" && d != "" {
		env.UVTools = filepath.Join(d, "uv", "tools")
	}
	err := run(os.Args[1:], os.Stdin, os.Stdout, env)
	if errors.Is(err, errUsage) {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if errors.Is(err, errNotApproved) {
		os.Exit(3)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentsbom:", clean(err.Error()))
		os.Exit(1)
	}
}

var errUsage = errors.New("usage")

func run(args []string, in io.Reader, out io.Writer, env sbom.Env) error {
	fs := flag.NewFlagSet("agentsbom", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	inventory := fs.String("inventory", "", "")
	only := fs.String("for", "", "")
	packages := fs.Bool("packages", false, "")
	asJSON := fs.Bool("json", false, "")
	withAddons := fs.Bool("addons", false, "")
	osv := fs.String("osv", "", "")
	code := fs.Bool("code", false, "")
	approve := fs.Bool("approve", false, "")
	check := fs.Bool("check", false, "")
	approvals := fs.String("approvals", "", "")
	hashModels := fs.Bool("hash-models", false, "")
	var archives []string
	fs.Func("image", "", func(f string) error { archives = append(archives, f); return nil })
	if err := fs.Parse(args); err != nil || (*inventory != "" && fs.NArg() > 0) || (*inventory == "" && fs.NArg() == 0 && len(archives) == 0 && !*withAddons) ||
		(*approve && *check) || (*asJSON && (*approve || *check)) {
		return errUsage
	}
	var images []*sbom.Image
	for _, name := range archives {
		list, err := readImages(name, *code)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		images = append(images, list...)
	}
	var servers []sbom.Server
	if *inventory == "" {
		for _, img := range images {
			servers = append(servers, img.Server())
		}
	}
	if *inventory != "" {
		if *inventory != "-" {
			f, err := os.Open(*inventory)
			if err != nil {
				return err
			}
			defer f.Close()
			in = f
		}
		var err error
		if servers, err = sbom.ReadInventory(in); err != nil {
			return err
		}
	}
	for _, d := range fs.Args() {
		abs, err := filepath.Abs(d)
		if err != nil {
			return err
		}
		servers = append(servers, sbom.Server{ID: filepath.Base(abs), Name: filepath.Base(abs), Dir: abs})
	}
	var addons []*sbom.Addon
	env.HashModels = *hashModels
	if *withAddons {
		addons = sbom.FindAddons(sbom.Host(), env)
	}
	if *only != "" {
		var some []*sbom.Addon
		for _, a := range addons {
			for _, n := range append([]string{a.Name}, a.Agents...) {
				if strings.EqualFold(n, *only) {
					some = append(some, a)
					break
				}
			}
		}
		addons = some
		var keep []sbom.Server
		for _, v := range servers {
			for _, n := range append([]string{v.Name, v.ID}, v.Agents...) {
				if strings.EqualFold(n, *only) {
					keep = append(keep, v)
					break
				}
			}
		}
		if len(keep)+len(addons) == 0 {
			return fmt.Errorf("no agent, MCP server or add-on is called %q", *only)
		}
		servers = keep
	}
	rep := sbom.ScanAddons(sbom.Host(), env, addons, servers, images...)
	if *code {
		rep.CheckCode()
	}
	if *osv != "" {
		if st, err := os.Stat(*osv); err != nil || !st.IsDir() {
			return fmt.Errorf("%s is not a folder", *osv)
		}
		var open []*os.File
		defer func() {
			for _, f := range open {
				f.Close()
			}
		}()
		err := rep.CheckVulnerabilities(func(name string) (io.ReaderAt, int64, error) {
			f, err := os.Open(filepath.Join(*osv, name))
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
		if err != nil {
			return err
		}
	}
	if *approve || *check {
		if *approvals == "" {
			*approvals = dialog.Path(env.Config, env.Home)
		}
		if *check {
			return checkApprovals(out, rep, *approvals, *packages)
		}
		return approveAll(out, rep, *approvals, *packages, *osv != "")
	}
	if *asJSON {
		return rep.WriteCycloneDX(out, time.Now(), env.Home)
	}
	if err := show(out, rep, *packages); err != nil {
		return err
	}
	showCode(out, rep, *packages)
	showVulnerabilities(out, rep, time.Now())
	return nil
}

func readImages(name string, withCode bool) ([]*sbom.Image, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return sbom.ReadImages(f, st.Size(), withCode)
}

func showAddons(out io.Writer, rep *sbom.Report) {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ADD-ON\tKIND\tUSED BY\tVERSION\tSKILLS\tSERVERS\tRUNS BY ITSELF")
	for _, a := range rep.Addons {
		skills := 0
		for _, p := range a.Parts {
			if p.Type == "skill" {
				skills++
			}
		}
		version, kind := a.Package.Version, a.Kind
		if version == "" {
			version = "-"
		}
		if a.Off {
			kind += " (off)"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\t%d\n", clean(a.Name), kind, clean(strings.Join(a.Agents, ", ")), clean(version), skills, len(a.Servers), len(a.Runs))
	}
	w.Flush()
	for _, a := range rep.Addons {
		var lines []string
		if a.Package.Resolved != "" {
			l := "from " + a.Package.Resolved
			if a.Package.Commit != "" && a.Package.Commit != a.Package.Version {
				l += ", commit " + a.Package.Commit[:12]
			}
			lines = append(lines, l)
		}
		for _, r := range a.Runs {
			lines = append(lines, "runs on its own, "+r)
		}
		lines = append(lines, a.Notes...)
		for _, g := range a.Gaps {
			lines = append(lines, "gap: "+g)
		}
		if len(lines) > 0 {
			fmt.Fprintln(out, "\n"+clean(a.Name)+" ("+a.Kind+")")
		}
		for _, l := range lines {
			fmt.Fprintln(out, "  "+clean(l))
		}
	}
}

func show(out io.Writer, rep *sbom.Report, packages bool) error {
	if len(rep.Addons) > 0 {
		showAddons(out, rep)
		// Remote servers of add-ons are named above; there is no code to list.
		var keep []sbom.Result
		for _, r := range rep.Results {
			if r.Server.Addon == "" || r.Server.URL == "" {
				keep = append(keep, r)
			}
		}
		if len(keep) == 0 {
			return nil
		}
		fmt.Fprintln(out)
		local := *rep
		local.Results = keep
		rep = &local
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "SERVER\tUSED BY\tPACKAGE\tPACKAGES\tINSTALL SCRIPTS")
	resolved := 0
	for _, r := range rep.Results {
		names, count, scripts := "not resolved", "-", "-"
		if r.Resolved {
			resolved++
			var n []string
			for _, d := range r.Roots {
				n = append(n, rep.Packages[d].Label())
			}
			k, total := 0, 0
			for _, d := range r.Packages {
				if len(rep.Packages[d].InstallScripts) > 0 {
					k++
				}
				if rep.Packages[d].Type != "oci" {
					total++
				}
			}
			if len(n) > 3 {
				n = append(n[:3], "...")
			}
			names, count, scripts = strings.Join(n, ", "), fmt.Sprint(total), fmt.Sprint(k)
			if total == 0 {
				count, scripts = "?", "?"
			}
		}
		agents := strings.Join(r.Server.Agents, ", ")
		if agents == "" {
			agents = "-"
		}
		name := r.Server.Name
		if r.Server.Addon != "" && r.Server.Addon != name {
			name += " (from " + r.Server.Addon + ")"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", clean(name), clean(agents), clean(names), count, scripts)
	}
	w.Flush()
	fmt.Fprintf(out, "\n%d of %d servers resolved.\n", resolved, len(rep.Results))
	for _, r := range rep.Results {
		lines := append([]string{}, r.Notes...)
		for _, g := range r.Gaps {
			lines = append(lines, "gap: "+g)
		}
		if !r.Resolved {
			lines = []string{"not resolved: " + r.Reason}
		}
		for _, d := range r.Planned {
			if p := rep.Planned[d]; p.Name != "" {
				lines = append(lines, "would download: "+p.Type+" "+p.Label())
			}
		}
		if len(lines) > 0 {
			title := r.Server.Name
			if len(r.Server.Agents) > 0 {
				title += " (" + strings.Join(r.Server.Agents, ", ") + ")"
			}
			fmt.Fprintln(out, "\n"+clean(title))
		}
		for _, l := range lines {
			fmt.Fprintln(out, "  "+clean(l))
		}
		if packages && r.Resolved {
			for _, d := range r.Packages {
				p := rep.Packages[d]
				l := p.Type + " " + p.Label()
				if len(p.InstallScripts) > 0 {
					l += "  [install scripts: " + strings.Join(p.InstallScripts, ", ") + "]"
				}
				if p.Undeclared {
					l += "  [undeclared]"
				}
				fmt.Fprintln(out, "    "+clean(l))
			}
		}
	}
	return nil
}

func showCode(out io.Writer, rep *sbom.Report, all bool) {
	c := rep.CodeChecked
	if c == nil {
		return
	}
	strong := 0
	for _, f := range rep.Code {
		if f.Strong {
			strong++
		}
	}
	fmt.Fprintf(out, "\nCODE: %d warnings and %d things to look at in %d files\n", strong, len(rep.Code)-strong, c.Files)
	const most = 30
	for i, f := range rep.Code {
		if i == most && !all {
			fmt.Fprintf(out, "... and %d more; --packages shows them\n", len(rep.Code)-most)
			break
		}
		word := "look at"
		if f.Strong {
			word = "WARNING"
		}
		fmt.Fprintf(out, "%s  %s %s\n         %s:%d\n", word, clean(rep.Packages[f.Dir].Label()), clean(f.What), clean(f.File), f.Line)
	}
	if len(c.Gaps) > 0 && !all {
		fmt.Fprintf(out, "gap: %d packages have parts this cannot read, such as compiled files; --packages lists them\n", len(c.Gaps))
	} else {
		for _, g := range c.Gaps {
			fmt.Fprintln(out, "gap: "+clean(g))
		}
	}
	fmt.Fprintln(out, "No warning does not mean harmless: this only finds known tricks.")
}

func showVulnerabilities(out io.Writer, rep *sbom.Report, now time.Time) {
	c := rep.Checked
	if c == nil {
		return
	}
	// Who loads a package decides whether its problem matters.
	users := map[string][]string{}
	for _, r := range rep.Results {
		name := r.Server.Name
		if r.Server.Addon != "" && r.Server.Addon != name {
			name += " (from " + r.Server.Addon + ")"
		}
		for _, d := range append(r.Packages[:len(r.Packages):len(r.Packages)], r.Planned...) {
			users[d] = append(users[d], name)
		}
	}
	fmt.Fprintf(out, "\nKNOWN VULNERABILITIES: %d in %d packages checked", len(rep.Vulnerabilities), c.Packages)
	if c.Planned > 0 {
		fmt.Fprintf(out, " and %d not downloaded yet", c.Planned)
	}
	if !c.Newest.IsZero() {
		fmt.Fprintf(out, ", OSV data from %s", c.Newest.Format(time.DateOnly))
	}
	fmt.Fprintln(out)
	if len(rep.Vulnerabilities) > 0 {
		w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "\nSEVERITY\tID\tPACKAGE\tFIXED IN\tUSED BY\tPROBLEM")
		for _, v := range rep.Vulnerabilities {
			severity, fixed := v.Severity, v.Fixed
			if v.Malicious {
				severity = "MALWARE"
			} else if v.Possible {
				severity, v.Summary = "MALWARE?", "some versions were malware, and it is not pinned: "+v.Summary
			}
			if fixed == "" {
				fixed = "-"
			}
			var labels, by []string
			for _, d := range v.Packages {
				p, note := rep.Packages[d], ""
				if p == nil {
					p, note = rep.Planned[d], " (not downloaded yet)"
				}
				labels, by = append(labels, p.Label()+note), append(by, users[d]...)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", severity, v.ID, clean(short(labels)), clean(fixed), clean(short(by)), clean(v.Summary))
		}
		w.Flush()
	}
	if len(c.Gaps) > 0 {
		fmt.Fprintln(out)
	}
	for _, g := range c.Gaps {
		fmt.Fprintln(out, "gap: "+clean(g))
	}
	if age := now.Sub(c.Newest); !c.Newest.IsZero() && age > 7*24*time.Hour {
		fmt.Fprintf(out, "The OSV data is %d days old. Download it again: new malware is added every day.\n", int(age.Hours()/24))
	}
}

// short joins different names, at most three.
func short(l []string) string {
	slices.Sort(l)
	l = slices.Compact(l)
	if len(l) > 3 {
		l = append(l[:3:3], "...")
	}
	return strings.Join(l, ", ")
}

var clean = dialog.Clean
