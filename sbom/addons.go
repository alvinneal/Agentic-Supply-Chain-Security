package sbom

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Addon is something that extends or steers an agent: a plugin, a desktop
// extension, a skill, an instruction file, or settings that run programs. Unlike a package it can hold instructions the agent follows,
// commands the agent runs on its own, and MCP servers.
type Addon struct {
	Kind    string // plugin, extension, skill, instructions, command, subagent, settings or model
	Name    string
	Agents  []string
	Off     bool // installed but turned off
	Package *Package
	Parts   []*Package // skills of a plugin, imported instructions, scripts that settings start
	Servers []Server   // MCP servers it brings
	Runs    []string   // what it starts without being asked, e.g. "SessionStart: hooks/a.js"
	Notes   []string
	Gaps    []string

	base string // project folder of a settings file
}

const maxAddons = 5000 // per folder

// Folders of the home folder that agents load skills from.
var skillDirs = []struct{ dir, agent string }{
	{".claude/skills", "Claude Code"},
	{".codex/skills", "Codex"},
	{".codex/skills/.system", "Codex"},
	{".gemini/skills", "Gemini CLI"},
	{".cursor/skills", "Cursor"},
	{".copilot/skills", "GitHub Copilot"},
	{".config/opencode/skills", "OpenCode"},
	{".agents/skills", "agents that read ~/.agents"},
}

// Programs that can fetch code each time they run.
var downloaders = set("npx npm pnpm pnpx yarn bun bunx deno uvx uv pip pip3 pipx docker podman curl wget git gh")

// Files a skill can ask the agent to run.
var programExt = set(".sh .bash .zsh .py .js .mjs .cjs .ts .rb .pl .php .lua .ps1 .bat .cmd .exe .go .jar .so .dylib .dll .node .wasm")

var (
	// Claude Code runs these when a skill is loaded, before the model sees it.
	inlineCmdRE = regexp.MustCompile("(?m)(?:^|\\s)!`[^`\n]+`")
	fencedCmdRE = regexp.MustCompile("(?m)^[ \t]*(?:```|~~~)+!")
	yamlKeyRE   = regexp.MustCompile(`^([A-Za-z][A-Za-z_-]*):\s*(.*)$`)
	systemRE    = regexp.MustCompile(`^/(?:usr/)?s?bin/|^/usr/(?:lib|libexec)/|^/System/`)
	plainWordRE = regexp.MustCompile(`^[A-Za-z0-9_@][A-Za-z0-9_@./+-]{0,99}$`)
	rootVarRE   = regexp.MustCompile(`\$\{?(?:CLAUDE_PLUGIN_ROOT|PLUGIN_ROOT|extensionPath|__dirname)\}?`)
)

type finder struct {
	*scanner
	claude string // Claude Code's folder
	out    []*Addon
	byDir  map[string]*Addon
}

// FindAddons lists the add-ons of the agents in the home folder and of the
// projects Claude Code knows. It reads their descriptions, never their settings'
// values, which can hold passwords.
func FindAddons(f FS, env Env) []*Addon {
	x := &finder{scanner: newScanner(f, env), claude: env.ClaudeDir, byDir: map[string]*Addon{}}
	if x.claude == "" {
		x.claude = path.Join(env.Home, ".claude")
	}
	x.claudePlugins()
	x.otherPlugins()
	x.desktopExtensions()
	x.skills()
	x.steering()
	x.models()
	sort.SliceStable(x.out, func(i, j int) bool {
		a, b := x.out[i], x.out[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Name < b.Name
	})
	return x.out
}

func (x *finder) json(p string) map[string]json.RawMessage {
	b, err := readFile(x.fs, p, maxLockfile)
	if err != nil {
		return nil
	}
	return object(b)
}

func items(raw json.RawMessage) []json.RawMessage {
	var l []json.RawMessage
	if json.Unmarshal(raw, &l) != nil {
		return nil
	}
	return l
}

func texts(raw json.RawMessage) []string {
	var out []string
	for _, v := range items(raw) {
		out = append(out, text(v))
	}
	return out
}

func (x *finder) dirs(p string) []string {
	ents, _ := x.fs.ReadDir(p)
	var out []string
	for _, e := range ents {
		if c := path.Join(p, e.Name()); !strings.HasPrefix(e.Name(), ".") && x.isDir(c) && len(out) < maxAddons {
			out = append(out, c)
		}
	}
	return out
}

// add registers the add-on whose main file is dir/file. One that is found
// twice, through a link or in two scopes, stays one.
func (x *finder) add(kind, name, dir, file, agent string, off bool) (*Addon, bool) {
	real, err := x.fs.EvalSymlinks(dir)
	if err != nil {
		real = dir
	}
	key := path.Join(real, file)
	if a := x.byDir[key]; a != nil {
		a.Agents, a.Off = uniq(append(a.Agents, agent)), a.Off && off
		for i := range a.Servers {
			a.Servers[i].Agents, a.Servers[i].Off = a.Agents, a.Off
		}
		return a, false
	}
	a := &Addon{Kind: kind, Name: name, Agents: []string{agent}, Off: off,
		Package: &Package{Type: kind, Name: name, Dir: key, root: real}}
	if err != nil {
		a.gap("its folder does not exist or cannot be read")
	} else if x.aboveHome(real) {
		a.gap("its folder is the home folder or above it, so it is not examined")
		a.Package.root = ""
		x.byDir[key] = a
		x.out = append(x.out, a)
		return a, false
	}
	x.byDir[key] = a
	x.out = append(x.out, a)
	return a, true
}

// Folder is the folder that holds a plugin, extension or skill and nothing
// else, or "" for other kinds.
func (a *Addon) Folder() string {
	switch a.Kind {
	case "plugin", "extension", "skill":
		return a.Package.root
	}
	return ""
}

// Folders is where the files are that its fingerprints cover. Settings are left
// out: they can hold passwords, and only a part of them is compared.
func (a *Addon) Folders() []Folder {
	if a.Kind == "settings" || a.Kind == "model" {
		return nil
	}
	var l []Folder
	for _, p := range append([]*Package{a.Package}, a.Parts...) {
		switch {
		case p.file:
			l = append(l, Folder{Dir: path.Dir(p.Dir), File: path.Base(p.Dir)})
		case p.root != "":
			l = append(l, Folder{Dir: p.root, Addon: true})
		}
	}
	return folders(l)
}

func (a *Addon) gap(f string, v ...any)  { a.Gaps = append(a.Gaps, fmt.Sprintf(f, v...)) }
func (a *Addon) note(f string, v ...any) { a.Notes = append(a.Notes, fmt.Sprintf(f, v...)) }

// ---- Claude Code ----

func (x *finder) claudePlugins() {
	dir := path.Join(x.claude, "plugins")
	if x.env.ClaudePlugins != "" {
		dir = x.env.ClaudePlugins
	}
	settings := func(p string) map[string]json.RawMessage { return object(x.json(p)["enabledPlugins"]) }
	user := settings(path.Join(x.claude, "settings.json"))
	markets := x.json(path.Join(dir, "known_marketplaces.json"))

	installed := object(x.json(path.Join(dir, "installed_plugins.json"))["plugins"])
	for _, id := range sortedKeys(installed) {
		name, market, _ := strings.Cut(id, "@")
		records := items(installed[id])
		if records == nil {
			records = []json.RawMessage{installed[id]} // written by older versions
		}
		for _, raw := range records {
			r := object(raw)
			root := text(r["installPath"])
			if !path.IsAbs(root) {
				continue
			}
			on := string(user[id])
			if p := text(r["projectPath"]); p != "" {
				for _, f := range []string{"settings.json", "settings.local.json"} {
					if v := settings(path.Join(p, ".claude", f))[id]; v != nil {
						on = string(v)
					}
				}
			}
			a, isNew := x.add("plugin", name, root, ".claude-plugin/plugin.json", "Claude Code", on != "true")
			if !isNew {
				continue
			}
			p := a.Package
			p.Version = text(r["version"])
			if c := text(r["gitCommitSha"]); commitRE.MatchString(c) {
				p.Commit = c
			}
			m := object(markets[market])
			at := text(m["installLocation"])
			if at == "" {
				at = path.Join(dir, "marketplaces", market)
			}
			var entry map[string]json.RawMessage
			for _, e := range items(x.json(path.Join(at, ".claude-plugin/marketplace.json"))["plugins"]) {
				if o := object(e); text(o["name"]) == name {
					entry = o
				}
			}
			p.Resolved, p.subpath = source(m["source"]), strings.Trim(path.Clean("/"+text(entry["source"])), "/")
			if s := source(entry["source"]); s != "" {
				p.Resolved, p.subpath = s, strings.Trim(path.Clean("/"+text(object(entry["source"])["path"])), "/")
			}
			if p.Resolved == "" {
				a.gap("where it was installed from is not known")
			}
			if string(m["autoUpdate"]) == "true" {
				a.note("its marketplace updates it automatically, so its contents can change at any start")
			}
			x.plugin(a, entry)
		}
	}

	for _, account := range x.dirs(path.Join(dir, "synced")) {
		for _, root := range x.dirs(account) {
			meta := x.json(root + ".meta.json")
			a, isNew := x.add("plugin", path.Base(root), root, ".claude-plugin/plugin.json", "Claude Code", false)
			if isNew {
				a.note("synced from the Claude account; no source or commit is recorded")
				if m := text(meta["marketplace_name"]); m != "" {
					a.note("from the marketplace %s", m)
				}
				x.plugin(a, nil)
			}
		}
	}
}

// source returns the public address of a marketplace or plugin source.
func source(raw json.RawMessage) string {
	o := object(raw)
	if r := text(o["repo"]); r != "" && text(o["source"]) == "github" {
		return publicURL("https://github.com/" + r)
	}
	u := text(o["url"])
	if rest, ok := strings.CutPrefix(u, "git@"); ok {
		u = "ssh://" + strings.Replace(rest, ":", "/", 1)
	}
	return publicURL(strings.TrimSuffix(u, ".git"))
}

// ---- Gemini CLI, Codex ----

func (x *finder) otherPlugins() {
	for _, root := range x.dirs(path.Join(x.env.Home, ".gemini/extensions")) {
		if a, isNew := x.add("plugin", path.Base(root), root, "gemini-extension.json", "Gemini CLI", false); isNew {
			if p := publicURL(text(x.json(path.Join(root, ".gemini-extension-install.json"))["source"])); p != "" {
				a.Package.Resolved = p
			} else {
				a.gap("where it was installed from is not known")
			}
			a.note("whether it is turned off is not checked")
			x.plugin(a, nil)
		}
	}
	for _, market := range x.dirs(path.Join(x.env.Home, ".codex/plugins/cache")) {
		for _, plugin := range x.dirs(market) {
			for _, root := range x.dirs(plugin) {
				file := ".codex-plugin/plugin.json"
				if x.isFile(path.Join(root, "plugin.json")) {
					file = "plugin.json"
				}
				if a, isNew := x.add("plugin", path.Base(plugin), root, file, "Codex", false); isNew {
					a.gap("where it was installed from is not known")
					a.note("whether it is turned off is not checked")
					x.plugin(a, nil)
				}
			}
		}
	}
}

// ---- what a plugin holds ----

// inside returns the real path of a file the plugin names, or "" with a gap
// if it is missing or lies outside the plugin.
func (x *finder) inside(a *Addon, rel, what string) string {
	root := a.Package.root
	real, err := x.fs.EvalSymlinks(path.Join(root, rel))
	switch {
	case err != nil:
		a.gap("%s is missing: %s", what, printable(rel))
	case real != root && !inside(real, root):
		a.gap("%s lies outside its folder: %s", what, printable(rel))
	default:
		return real
	}
	return ""
}

func printable(s string) string {
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

func (x *finder) plugin(a *Addon, entry map[string]json.RawMessage) {
	p := a.Package
	b, err := readFile(x.fs, p.Dir, maxManifest)
	m := object(b)
	if m == nil && (err == nil || entry == nil) {
		a.gap("its description (%s) is missing or cannot be read", path.Base(p.Dir))
	}
	if n := text(m["name"]); n != "" {
		if a.Kind == "plugin" && entry == nil {
			p.Name, a.Name = n, n // folder names of synced plugins can be random
		} else if n != a.Name {
			a.note("installed as %s but calls itself %s", a.Name, n)
		}
	}
	if v := text(m["version"]); p.Version == "" {
		p.Version = v
	} else if v != "" && v != p.Version {
		a.gap("installed as version %s, but its files say %s", p.Version, v)
	}
	openai := object(object(m["extensions"])["com.openai"])
	experimental := object(m["experimental"])

	// each calls f for every JSON object behind a component: in the default
	// file, a file the manifest names, or written directly in the manifest.
	each := func(what, file, key string, f func(raw json.RawMessage)) {
		read := func(rel string) {
			if real := x.inside(a, rel, what); real != "" {
				if b, err := readFile(x.fs, real, maxManifest); err != nil || !json.Valid(b) {
					a.gap("%s cannot be read: %s", what, printable(rel))
				} else {
					f(b)
				}
			}
		}
		def := path.Clean(file)
		if _, err := x.fs.Lstat(path.Join(p.root, def)); err == nil {
			read(def)
		}
		var handle func(raw json.RawMessage, deep bool)
		handle = func(raw json.RawMessage, deep bool) {
			if s := text(raw); s != "" {
				switch {
				case strings.Contains(s, "://") || path.Ext(s) == ".mcpb" || path.Ext(s) == ".dxt":
					a.gap("%s comes from a bundle that is not examined: %s", what, printable(path.Base(s)))
				case path.Clean(s) != def:
					read(s)
				}
			} else if l := items(raw); l != nil && deep {
				for _, v := range l {
					handle(v, false)
				}
			} else if len(raw) > 0 {
				f(raw)
			}
		}
		for _, src := range []map[string]json.RawMessage{m, experimental, openai, entry} {
			handle(src[key], key != "monitors")
		}
	}

	servers := map[string]json.RawMessage{}
	for _, file := range []string{".mcp.json", "mcp.json"} {
		key := "mcpServers"
		if file == "mcp.json" {
			if !strings.Contains(p.Dir, "/.codex/") {
				continue
			}
			key = ""
		}
		each("a list of MCP servers", file, key, func(raw json.RawMessage) {
			o := object(raw)
			if in := object(o["mcpServers"]); in != nil {
				o = in
			}
			for k, v := range o {
				servers[k] = v
			}
		})
	}
	var remote, unknown []string
	for _, name := range sortedKeys(servers) {
		switch v := x.server(a, name, object(servers[name])); {
		case v.Command != "":
		case v.URL != "":
			host := "unreadable address"
			if u, err := url.Parse(v.URL); err == nil && u.Hostname() != "" {
				host = u.Hostname()
			}
			remote = append(remote, printable(name)+" ("+host+")")
		default:
			unknown = append(unknown, printable(name))
		}
	}
	if len(remote) > 0 {
		a.note("connects to %s: %s", count(len(remote), "remote MCP server"), strings.Join(remote, ", "))
	}
	if len(unknown) > 0 {
		a.note("names %s without a command or address: %s", count(len(unknown), "MCP server"), strings.Join(unknown, ", "))
	}

	each("a hook file", "hooks/hooks.json", "hooks", func(raw json.RawMessage) {
		if in := object(object(raw)["hooks"]); in != nil {
			raw = object(raw)["hooks"]
		}
		x.hooks(a, raw)
	})
	each("a monitor file", "monitors/monitors.json", "monitors", func(raw json.RawMessage) {
		for _, v := range items(raw) {
			x.runs(a, "background monitor", object(v))
		}
	})
	each("a language server file", ".lsp.json", "lspServers", func(raw json.RawMessage) {
		o := object(raw)
		for _, k := range sortedKeys(o) {
			x.runs(a, "language server", object(o[k]))
		}
	})
	if ents, _ := x.fs.ReadDir(path.Join(p.root, "bin")); len(ents) > 0 && a.Agents[0] == "Claude Code" {
		for _, e := range ents[:min(len(ents), maxAddons)] {
			a.Runs = append(a.Runs, "command for the agent's shell: bin/"+printable(e.Name()))
		}
	}

	// Skills: the default folder, plus those the manifest names.
	seen := map[string]bool{}
	skill := func(dir string) bool {
		if !x.isFile(path.Join(dir, "SKILL.md")) {
			return false
		}
		if real := x.inside(a, strings.TrimPrefix(dir, p.root), "a skill"); real != "" && !seen[real] {
			seen[real] = true
			s := &Package{Type: "skill", Name: path.Base(real), Dir: path.Join(real, "SKILL.md"), root: real}
			notes, gaps := x.skill(s)
			for _, n := range notes {
				a.note("skill %s: %s", s.Name, n)
			}
			s.Gaps = gaps
			for _, g := range gaps {
				a.gap("skill %s: %s", s.Name, g)
			}
			a.Parts = append(a.Parts, s)
			p.Deps = append(p.Deps, s.Dir)
		}
		return true
	}
	under := func(dir string) {
		if !skill(dir) {
			for _, d := range x.dirs(dir) {
				skill(d)
			}
		}
	}
	under(path.Join(p.root, "skills"))
	for _, src := range []map[string]json.RawMessage{m, entry} {
		refs := texts(src["skills"])
		if s := text(src["skills"]); s != "" {
			refs = []string{s}
		}
		for _, r := range refs {
			if real := x.inside(a, r, "a skill folder"); real != "" {
				under(real)
			}
		}
	}
	if len(a.Parts) == 0 {
		skill(p.root)
	}
	x.each(path.Join(p.root, "agents"), ".md", func(f string) {
		if b, err := readFile(x.fs, f, maxManifest); err == nil {
			if n := hiddenText(b); n != "" {
				a.note("subagent %s: %s", printable(path.Base(f)), n)
			}
		}
	})
	ents, _ := x.fs.ReadDir(path.Join(p.root, "commands"))
	for _, e := range ents {
		if path.Ext(e.Name()) == ".md" {
			if b, err := readFile(x.fs, path.Join(p.root, "commands", e.Name()), maxManifest); err != nil {
				a.gap("a command cannot be read: %s", printable(e.Name()))
			} else {
				for _, n := range textNotes(b) {
					a.note("command %s: %s", printable(e.Name()), n)
				}
				n := loadTimeCommands(b)
				if n == 0 {
					continue
				}
				a.Runs = append(a.Runs, fmt.Sprintf("use of /%s: %s", strings.TrimSuffix(e.Name(), ".md"), count(n, "shell command")))
			}
		}
	}
	if x.isDir(path.Join(p.root, "node_modules")) {
		a.gap("it holds npm packages that are fingerprinted with it but not listed one by one")
	}
	a.Runs = uniq(a.Runs)
}

func (x *finder) server(a *Addon, name string, o map[string]json.RawMessage) Server {
	put := func(s string) string {
		s = rootVarRE.ReplaceAllLiteralString(s, a.Package.root)
		return strings.NewReplacer("${HOME}", x.env.Home, "${/}", "/", "${pathSeparator}", "/").Replace(s)
	}
	v := Server{ID: a.Kind + ":" + a.Name + ":" + name, Name: name, Addon: a.Name, Agents: a.Agents, Off: a.Off,
		Command: put(text(o["command"])), Cwd: put(text(o["cwd"])), URL: text(o["url"])}
	if v.URL == "" {
		v.URL = text(o["httpUrl"]) // Gemini CLI
	}
	for _, s := range texts(o["args"]) {
		v.Args = append(v.Args, put(s))
	}
	if text(o["headersHelper"]) != "" {
		a.Runs = append(a.Runs, "sign-in to "+printable(name)+": a program")
	}
	if v.Command != "" || v.URL != "" {
		a.Servers = append(a.Servers, v)
	}
	return v
}

func count(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}

// hooks reads a map of events. Most agents group the commands of an event;
// Cursor and GitHub Copilot list them directly.
func (x *finder) hooks(a *Addon, raw json.RawMessage) {
	o := object(raw)
	for _, event := range sortedKeys(o) {
		for _, group := range items(o[event]) {
			g := object(group)
			if g["hooks"] == nil && g != nil {
				x.runs(a, event, g)
			}
			for _, h := range items(g["hooks"]) {
				x.runs(a, event, object(h))
			}
		}
	}
}

// runs describes something the add-on starts on its own. It prints file names
// and program names, not the command line: that could hold a password.
func (x *finder) runs(a *Addon, when string, o map[string]json.RawMessage) {
	switch kind := text(o["type"]); kind {
	case "http":
		host := "an unknown address"
		if u, err := url.Parse(text(o["url"])); err == nil && u.Hostname() != "" {
			host = u.Hostname()
		}
		a.Runs = append(a.Runs, when+": sends data to "+host)
		return
	case "", "command", "stdio":
	default:
		a.Runs = append(a.Runs, when+": "+printable(kind))
		return
	}
	line := text(o["command"])
	if line == "" {
		line = text(o["bash"]) // GitHub Copilot
	}
	words := append(shellWords(line), texts(o["args"])...)
	var files, fetch []string
	program := ""
	has := map[string]bool{}
	for _, p := range a.Parts {
		has[p.Dir] = true
	}
	for _, w := range words {
		if loc := rootVarRE.FindStringIndex(w); loc != nil && strings.HasPrefix(w[loc[1]:], "/") && a.Package.root != "" {
			rel := w[loc[1]+1:]
			if strings.ContainsAny(rel, " \t\n") {
				continue // a quoted command; its words follow
			}
			files = append(files, printable(rel))
			x.inside(a, rel, "a file it runs")
			if program == "" {
				program = rel
			}
			continue
		}
		if p := x.script(a, w); a.Kind == "settings" && p != "" && (program != "" || strings.Contains(w, "/")) {
			if real, err := x.fs.EvalSymlinks(p); err == nil && x.isFile(real) {
				if !systemRE.MatchString(real) {
					files = append(files, x.short(real))
					if !has[real] {
						has[real] = true
						a.Parts = append(a.Parts, x.file("script", real))
						a.Package.Deps = append(a.Package.Deps, real)
					}
					if program == "" {
						program = "a script"
					}
					continue
				}
			} else if program == "" && strings.Contains(w, "/") && !strings.ContainsAny(w, " =") {
				a.gap("a file it runs is missing: %s", printable(x.short(p)))
			}
		}
		b := path.Base(w)
		if downloaders[b] {
			fetch = append(fetch, b)
		}
		if program == "" && w != "exec" && w != "env" && !strings.Contains(w, "=") {
			program = "a shell command"
			if plainWordRE.MatchString(b) {
				program = b
			}
		}
	}
	what := program
	if len(files) > 0 {
		what = strings.Join(uniq(files), ", ")
	}
	if what == "" {
		what = "an unknown command"
	}
	if len(fetch) > 0 {
		what += " (uses " + strings.Join(uniq(fetch), ", ") + ", which can download code)"
	}
	a.Runs = append(a.Runs, when+": "+what)
}

// ---- Claude Desktop ----

func (x *finder) desktopExtensions() {
	for _, d := range []struct{ dir, platform string }{
		{".config/Claude", "linux"},
		{"Library/Application Support/Claude", "darwin"},
	} {
		base := path.Join(x.env.Home, d.dir)
		if d.platform == "linux" && x.env.Config != "" {
			base = path.Join(x.env.Config, "Claude")
		}
		installs := object(x.json(path.Join(base, "extensions-installations.json"))["extensions"])
		blocked := map[string]bool{}
		if b, err := readFile(x.fs, path.Join(base, "extensions-blocklist.json"), maxLockfile); err == nil {
			for _, l := range items(b) {
				for _, e := range items(object(l)["entries"]) {
					blocked[text(object(e)["id"])] = true
				}
			}
		}
		for _, root := range x.dirs(path.Join(base, "Claude Extensions")) {
			id := path.Base(root)
			state := x.json(path.Join(base, "Claude Extensions Settings", id+".json"))["isEnabled"]
			a, isNew := x.add("extension", id, root, "manifest.json", "Claude Desktop", string(state) == "false")
			if !isNew {
				continue
			}
			x.extension(a, id, d.platform, object(installs[id]))
			if blocked[id] {
				a.note("WARNING: it is on Claude Desktop's list of blocked extensions")
			}
		}
	}
}

func (x *finder) extension(a *Addon, id, platform string, rec map[string]json.RawMessage) {
	p := a.Package
	b, err := readFile(x.fs, p.Dir, maxManifest)
	m := object(b)
	if err != nil || m == nil {
		a.gap("its description (manifest.json) is missing or cannot be read")
		return
	}
	if n := text(m["name"]); n != "" {
		a.Name, p.Name = n, n
	}
	p.Version = text(m["version"])
	if rec == nil {
		a.gap("Claude Desktop has no record of installing it")
	} else {
		if v := text(rec["version"]); v != p.Version {
			a.gap("installed as version %s, but its files say %s", v, p.Version)
		}
		if h, err := hex.DecodeString(text(rec["hash"])); err == nil && len(h) == 32 {
			p.Integrity = "sha256-" + base64.StdEncoding.EncodeToString(h)
		}
		if s := text(object(rec["signatureInfo"])["status"]); s != "" && s != "signed" {
			a.note("its signature status is %q", s)
		}
	}
	p.Resolved = publicURL(text(object(m["repository"])["url"]))
	if p.Resolved != "" {
		a.note("its source address is what it says about itself")
	}

	s := object(m["server"])
	cfg := object(s["mcp_config"])
	if cfg == nil {
		cfg = map[string]json.RawMessage{}
	}
	for k, v := range object(object(cfg["platform_overrides"])[platform]) {
		cfg[k] = v
	}
	if text(cfg["command"]) == "" {
		if kind := text(s["type"]); kind != "" {
			v := Server{ID: "extension:" + id, Name: a.Name, Addon: a.Name, Agents: a.Agents, Off: a.Off, Dir: p.root}
			a.Servers = append(a.Servers, v)
		} else {
			a.gap("it does not say how its server is started")
		}
		return
	}
	x.server(a, a.Name, cfg)
	v := &a.Servers[len(a.Servers)-1]
	v.ID = "extension:" + id
	if v.Cwd == "" {
		v.Cwd = p.root
	}
}

// ---- skills ----

func (x *finder) skills() {
	find := func(dir, agent, note string) {
		for _, root := range x.dirs(dir) {
			// Claude Code loads a skill folder with a manifest as a plugin.
			if agent == "Claude Code" && x.isFile(path.Join(root, ".claude-plugin/plugin.json")) {
				if a, isNew := x.add("plugin", path.Base(root), root, ".claude-plugin/plugin.json", agent, false); isNew {
					a.note("it is a plugin in a skills folder; no source is recorded")
					x.plugin(a, nil)
				}
				continue
			}
			if !x.isFile(path.Join(root, "SKILL.md")) {
				continue
			}
			a, isNew := x.add("skill", path.Base(root), root, "SKILL.md", agent, false)
			if !isNew {
				continue
			}
			notes, gaps := x.skill(a.Package)
			a.Notes, a.Gaps = append(a.Notes, notes...), append(a.Gaps, gaps...)
			if note != "" {
				a.note("%s", note)
			}
		}
	}
	for _, d := range skillDirs {
		dir := path.Join(x.env.Home, d.dir)
		if d.dir == ".claude/skills" {
			dir = path.Join(x.claude, "skills")
			for _, account := range x.dirs(path.Join(dir, "synced")) {
				find(account, d.agent, "synced from the Claude account")
			}
		}
		find(dir, d.agent, "")
	}
	// Projects bring skills too, and a cloned project brings a stranger's.
	for _, p := range x.projects() {
		find(path.Join(p, ".claude/skills"), "Claude Code", "only in the project "+path.Base(p))
	}
}

// projects lists the folders Claude Code was used in, except the home folder.
func (x *finder) projects() []string {
	if x.env.Project != "" {
		if x.aboveHome(x.env.Project) {
			return nil
		}
		return []string{path.Clean(x.env.Project)}
	}
	config := path.Join(x.env.Home, ".claude.json")
	if x.env.ClaudeDir != "" {
		config = path.Join(x.claude, ".claude.json")
	}
	var out []string
	for _, p := range sortedKeys(object(x.json(config)["projects"])) {
		if p = path.Clean(p); path.IsAbs(p) && !x.aboveHome(p) {
			out = append(out, p)
		}
	}
	return out
}

// skill reads one skill. What it says is for the agent, so what matters here
// is what makes something run.
func (x *finder) skill(p *Package) (notes, gaps []string) {
	b, err := readFile(x.fs, p.Dir, maxManifest)
	if err != nil {
		return nil, []string{"SKILL.md cannot be read"}
	}
	h := frontmatter(b)
	p.Version = strings.Trim(h["version"], `"'`)
	if len(p.Version) > 50 || strings.ContainsAny(p.Version, " \t") {
		p.Version = ""
	}
	if n := loadTimeCommands(b); n > 0 {
		notes = append(notes, "runs "+count(n, "shell command")+" while it is loaded, before the agent reads it")
	}
	notes = append(notes, textNotes(b)...)
	programs, outside, n := 0, 0, 0
	var walk func(d string)
	walk = func(d string) {
		ents, err := x.fs.ReadDir(d)
		if err != nil {
			gaps = append(gaps, "a folder cannot be read")
			return
		}
		for _, e := range ents {
			c := path.Join(d, e.Name())
			if n++; n > maxPkgFiles {
				return
			}
			if e.Type()&fs.ModeSymlink != 0 {
				if real, err := x.fs.EvalSymlinks(c); err != nil || !inside(real, p.root) {
					outside++
				}
				continue
			}
			if e.IsDir() {
				if e.Name() != ".git" {
					walk(c)
				}
				continue
			}
			if programExt[strings.ToLower(path.Ext(c))] {
				programs++
			} else if st, err := x.fs.Lstat(c); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 && x.shebang(c) != "" {
				programs++
			}
		}
	}
	walk(p.root)
	if programs > 0 {
		notes = append(notes, "brings "+count(programs, "program file"))
	}
	if outside > 0 {
		gaps = append(gaps, fmt.Sprintf("%d links lead outside its folder; what they point to is not examined", outside))
	}
	return notes, gaps
}

func loadTimeCommands(b []byte) int {
	return len(inlineCmdRE.FindAll(b, -1)) + len(fencedCmdRE.FindAll(b, -1))
}

// frontmatter returns the top-level keys of a Markdown header. Lines below a
// key are joined to its value; that is all this tool needs of YAML.
func frontmatter(b []byte) map[string]string {
	out := map[string]string{}
	key := ""
	s := strings.ReplaceAll(strings.TrimPrefix(string(b), "\ufeff"), "\r\n", "\n")
	for i, l := range strings.Split(s, "\n") {
		if i == 0 {
			if strings.TrimRight(l, " \t") != "---" {
				return out
			}
			continue
		}
		if strings.TrimRight(l, " \t") == "---" {
			return out
		}
		if m := yamlKeyRE.FindStringSubmatch(l); m != nil {
			key = m[1]
			out[key] = strings.TrimSpace(m[2])
		} else if key != "" {
			out[key] = strings.TrimSpace(out[key] + " " + strings.TrimSpace(l))
		}
	}
	return map[string]string{} // never closed: not a header
}

// addAddons fingerprints the add-ons and puts them in the report.
func (s *scanner) addAddons(rep *Report, addons []*Addon) {
	for _, a := range addons {
		for _, p := range append([]*Package{a.Package}, a.Parts...) {
			s.pkgs[p.Dir] = p
			p.fs = s.fs
			var err error
			if p.file {
				if sum, _, err := s.hashFile(p.Dir, maxPkgBytes); err != nil {
					a.gap("%s: cannot be fingerprinted: %v", p.Name, plain(err))
				} else {
					p.Fingerprint = hex.EncodeToString(sum)
				}
			}
			if p.root == "" {
				continue
			}
			if p.Fingerprint, err = s.fingerprint(p.root, skipAddon); err != nil {
				a.gap("%s: files could not be fingerprinted: %v", p.Label(), err)
			}
		}
		if n := sourceNote(a.Kind, a.Package.Resolved); n != "" {
			a.Notes = append(a.Notes, strings.Replace(n, "from ", "it was installed from ", 1))
		}
		a.Gaps, a.Notes = uniq(a.Gaps), uniq(a.Notes)
		rep.Addons = append(rep.Addons, a)
	}
}

var inUseRE = regexp.MustCompile(`^\.in_use/\d+$`)

// skipAddon leaves out what changes in normal use: Claude Code's marks of
// running sessions, Git's own data and Python's compiled files.
func skipAddon(rel string) bool {
	return inUseRE.MatchString(rel) || path.Base(rel) == ".git" || path.Base(rel) == "__pycache__"
}
