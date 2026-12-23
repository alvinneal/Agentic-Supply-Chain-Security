package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

// This file finds the single files that steer an agent: instructions it
// follows, commands and subagents, and settings that make it run programs.

const (
	maxImportDepth = 4 // as in Claude Code
	agentsMD       = "agents that read AGENTS.md"
)

var (
	importRE = regexp.MustCompile(`(?:^|\s)@((?:\\ |[^\s\\])+)`)
	fenceRE  = regexp.MustCompile("(?ms)^[ \t]*(?:```.*?^[ \t]*```|~~~.*?^[ \t]*~~~)")
	spanRE   = regexp.MustCompile("`[^`\n]*`")
	// Codex settings are TOML, which this tool does not parse.
	tomlRunsRE = regexp.MustCompile(`(?m)^\s*(?:notify\s*=|hooks\s*[.=]|\[\[?\s*hooks\b)`)
)

// Settings of Claude Code whose value is a command line.
var helperKeys = strings.Fields("apiKeyHelper awsAuthRefresh awsCredentialExport customHeadersHelper gcpAuthRefresh otelHeadersHelper")

// Environment variables that make programs load code.
var loaderVars = set("NODE_OPTIONS LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES BASH_ENV ENV PYTHONSTARTUP PYTHONPATH PERL5OPT RUBYOPT GIT_SSH_COMMAND")

func (x *finder) short(p string) string {
	if h, err := x.fs.EvalSymlinks(x.env.Home); err == nil && inside(p, h) {
		return shorten(p, h)
	}
	return shorten(p, x.env.Home)
}

// shorten replaces the home folder, also where Claude Code turns a path into
// a folder name ("-home-alice-app").
func shorten(p, home string) string {
	if home == "" || home == "/" || !inside(p, home) {
		return p
	}
	flat := strings.NewReplacer("/", "-", ".", "-", "_", "-").Replace(home)
	return "~/" + strings.ReplaceAll(strings.TrimPrefix(p, home+"/"), flat, "~")
}

func (x *finder) steering() {
	home, claude := x.env.Home, x.claude
	const cc = "Claude Code"
	codex, gemini, copilot := path.Join(home, ".codex"), path.Join(home, ".gemini"), path.Join(home, ".copilot")

	for _, d := range []string{"/etc/claude-code", "/Library/Application Support/ClaudeCode"} {
		x.instructions(path.Join(d, "CLAUDE.md"), cc, "", true)
		x.settings(path.Join(d, "managed-settings.json"), cc, "")
		x.each(path.Join(d, "managed-settings.d"), ".json", func(p string) { x.settings(p, cc, "") })
	}
	x.settings("/etc/codex/hooks.json", "Codex", "")

	x.instructions(path.Join(claude, "CLAUDE.md"), cc, "", true)
	x.instructions(path.Join(codex, "AGENTS.md"), "Codex", "", false)
	x.instructions(path.Join(codex, "AGENTS.override.md"), "Codex", "", false)
	x.instructions(path.Join(gemini, "GEMINI.md"), "Gemini CLI", "", true)
	x.instructions(path.Join(copilot, "copilot-instructions.md"), "GitHub Copilot", "", true)
	x.instructions(path.Join(home, ".config/opencode/AGENTS.md"), "OpenCode", "", false)
	x.each(path.Join(copilot, "instructions"), ".instructions.md", func(p string) { x.instructions(p, "GitHub Copilot", "", false) })
	for _, d := range x.dirs(path.Join(claude, "projects")) {
		if a := x.instructions(path.Join(d, "memory/MEMORY.md"), cc, "", false); a != nil {
			a.note("written by the agent itself and read again at later starts")
		}
	}
	x.claudeFiles(claude, "")
	x.each(path.Join(codex, "prompts"), ".md", func(p string) { x.prompt("command", p, "Codex") })
	x.each(path.Join(gemini, "commands"), ".toml", func(p string) { x.prompt("command", p, "Gemini CLI") })

	x.settings(path.Join(claude, "settings.json"), cc, "")
	x.settings(path.Join(gemini, "settings.json"), "Gemini CLI", "")
	x.settings(path.Join(codex, "hooks.json"), "Codex", "")
	x.settings(path.Join(codex, "config.toml"), "Codex", "")
	x.settings(path.Join(home, ".cursor/hooks.json"), "Cursor", "")
	x.each(path.Join(copilot, "hooks"), ".json", func(p string) { x.settings(p, "GitHub Copilot", "") })

	for _, p := range x.projects() {
		// Agents also read the files of every folder above the project.
		for d := p; d != "/" && d != "."; d = path.Dir(d) {
			for _, f := range []string{"CLAUDE.md", ".claude/CLAUDE.md", "CLAUDE.local.md"} {
				if d != path.Clean(home) || f != ".claude/CLAUDE.md" {
					x.instructions(path.Join(d, f), cc, p, true)
				}
			}
			x.instructions(path.Join(d, "AGENTS.md"), agentsMD, p, true)
			x.instructions(path.Join(d, "AGENTS.override.md"), "Codex", p, false)
			x.instructions(path.Join(d, "GEMINI.md"), "Gemini CLI", p, true)
		}
		x.claudeFiles(path.Join(p, ".claude"), p)
		x.instructions(path.Join(p, ".cursorrules"), "Cursor", p, false)
		x.each(path.Join(p, ".cursor/rules"), ".mdc", func(f string) { x.instructions(f, "Cursor", p, false) })
		x.instructions(path.Join(p, ".github/copilot-instructions.md"), "GitHub Copilot", p, true)
		x.each(path.Join(p, ".github/instructions"), ".instructions.md", func(f string) { x.instructions(f, "GitHub Copilot", p, false) })
		x.each(path.Join(p, ".gemini/commands"), ".toml", func(f string) { x.prompt("command", f, "Gemini CLI") })

		x.settings(path.Join(p, ".claude/settings.json"), cc, p)
		x.settings(path.Join(p, ".claude/settings.local.json"), cc, p)
		x.settings(path.Join(p, ".gemini/settings.json"), "Gemini CLI", p)
		x.settings(path.Join(p, ".codex/hooks.json"), "Codex", p)
		x.settings(path.Join(p, ".codex/config.toml"), "Codex", p)
		x.settings(path.Join(p, ".cursor/hooks.json"), "Cursor", p)
		x.each(path.Join(p, ".github/hooks"), ".json", func(f string) { x.settings(f, "GitHub Copilot", p) })
	}
}

// claudeFiles reads the rules, commands and subagents of one .claude folder.
func (x *finder) claudeFiles(dir, project string) {
	x.each(path.Join(dir, "rules"), ".md", func(p string) { x.instructions(p, "Claude Code", project, true) })
	x.each(path.Join(dir, "commands"), ".md", func(p string) { x.prompt("command", p, "Claude Code") })
	x.each(path.Join(dir, "agents"), ".md", func(p string) { x.prompt("subagent", p, "Claude Code") })
}

// each calls f for the files with an ending in dir and the folders below it.
func (x *finder) each(dir, ending string, f func(p string)) {
	n := 0
	var walk func(d string, depth int)
	walk = func(d string, depth int) {
		ents, _ := x.fs.ReadDir(d)
		for _, e := range ents {
			p := path.Join(d, e.Name())
			if n++; n > maxAddons {
				return
			}
			if strings.HasSuffix(e.Name(), ending) && x.isFile(p) {
				f(p)
			} else if depth < 10 && x.isDir(p) { // the depth ends loops of links
				walk(p, depth+1)
			}
		}
	}
	walk(dir, 0)
}

// addFile registers an add-on that is one file. It returns nil if there is no
// such file or it is known already.
func (x *finder) addFile(kind, p, agent string) (*Addon, []byte) {
	if !x.isFile(p) {
		return nil, nil
	}
	real, err := x.fs.EvalSymlinks(p)
	if err != nil {
		return nil, nil
	}
	if a := x.byDir[real]; a != nil {
		a.Agents = uniq(append(a.Agents, agent))
		return nil, nil
	}
	a := &Addon{Kind: kind, Name: x.short(real), Agents: []string{agent}, Package: x.file(kind, real)}
	b, err := readFile(x.fs, real, maxManifest)
	if err != nil {
		a.gap("it cannot be read: %v", plain(err))
	}
	x.byDir[real] = a
	x.out = append(x.out, a)
	return a, b
}

func (x *finder) file(kind, real string) *Package {
	return &Package{Type: kind, Name: x.short(real), Dir: real, file: true}
}

// instructions registers a file whose text an agent follows, and the files it
// imports with "@path".
func (x *finder) instructions(p, agent, project string, imports bool) *Addon {
	a, b := x.addFile("instructions", p, agent)
	if a == nil {
		return nil
	}
	if n := hiddenText(b); n != "" {
		a.note("%s", n)
	}
	if !imports {
		return a
	}
	base := project
	if base == "" {
		base = path.Dir(a.Package.Dir)
	}
	if r, err := x.fs.EvalSymlinks(base); err == nil {
		base = r
	}
	seen := map[string]bool{a.Package.Dir: true}
	var follow func(from string, b []byte, depth int)
	follow = func(from string, b []byte, depth int) {
		b = spanRE.ReplaceAll(fenceRE.ReplaceAll(b, nil), nil)
		found := importRE.FindAllSubmatch(b, maxAddons)
		if len(found) == maxAddons {
			a.gap("%s has too many words with @; imports after the first %d are not examined", x.short(from), maxAddons)
		}
		for _, m := range found {
			t := strings.TrimRight(strings.ReplaceAll(string(m[1]), `\ `, " "), ".,;:)")
			if rest, ok := strings.CutPrefix(t, "~/"); ok {
				t = path.Join(x.env.Home, rest)
			}
			real, err := x.fs.EvalSymlinks(at(path.Dir(from), t))
			if err != nil || seen[real] || !x.isFile(real) {
				continue // most are names, such as @someone or @scope/package
			}
			if depth == maxImportDepth {
				a.gap("it imports files more than %d levels deep; those are not examined", maxImportDepth)
				return
			}
			seen[real] = true
			a.Parts = append(a.Parts, x.file("instructions", real))
			a.Package.Deps = append(a.Package.Deps, real)
			if inside(real, base) {
				a.note("imports %s", x.short(real))
			} else {
				a.note("imports a file from outside its folder: %s", x.short(real))
			}
			c, err := readFile(x.fs, real, maxManifest)
			if err != nil {
				a.gap("an imported file cannot be read: %s", x.short(real))
				continue
			}
			if n := hiddenText(c); n != "" {
				a.note("%s: %s", x.short(real), n)
			}
			follow(real, c, depth+1)
		}
	}
	follow(a.Package.Dir, b, 0)
	return a
}

// prompt registers a command or subagent.
func (x *finder) prompt(kind, p, agent string) {
	a, b := x.addFile(kind, p, agent)
	if a == nil {
		return
	}
	n := loadTimeCommands(b)
	if path.Ext(p) == ".toml" {
		n = strings.Count(string(b), "!{")
	}
	if kind == "command" && n > 0 && agent != "Codex" {
		a.Runs = append(a.Runs, "when it is used: "+count(n, "shell command"))
	}
	a.Notes = append(a.Notes, textNotes(b)...)
	if kind == "subagent" {
		h := frontmatter(b)
		if m := strings.Trim(h["permissionMode"], `"'`); loosened[m] {
			a.note("works in permission mode %s", m)
		}
		if _, ok := h["mcpServers"]; ok {
			a.note("its header names MCP servers; those are not examined")
		}
	}
}

var loosened = set("bypassPermissions acceptEdits auto dontAsk")

// textNotes reports what gives a skill, command or subagent more power than
// its text shows.
func textNotes(b []byte) (notes []string) {
	h := frontmatter(b)
	if _, ok := h["hooks"]; ok {
		notes = append(notes, "its header sets hooks, which run commands on their own")
	}
	if t := h["allowed-tools"]; strings.Contains(t, "Bash") || strings.Contains(t, "PowerShell") {
		notes = append(notes, "lets the agent run shell commands without asking: "+printable(t))
	}
	if n := hiddenText(b); n != "" {
		notes = append(notes, n)
	}
	return notes
}

// hiddenText looks for characters a person does not see but an agent reads.
func hiddenText(b []byte) string {
	n, flag := 0, false
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		tag := r >= 0xE0000 && r <= 0xE007F
		switch {
		case tag && flag: // part of a flag emoji, such as Scotland's
		case tag, r >= 0x202A && r <= 0x202E, r >= 0x2060 && r <= 0x2069, r == 0x200B, r == 0x200E, r == 0x200F,
			r == 0xFEFF && i > 0, r >= 0xE0100 && r <= 0xE01EF:
			n++
		}
		flag = r == 0x1F3F4 || flag && tag
		i += size
	}
	if n == 0 {
		return ""
	}
	return "WARNING: contains " + count(n, "invisible character") + ", which can hide instructions from you"
}

// ---- settings ----

// settings registers a settings file if it makes the agent run something or
// ask less. Its other contents, which can hold passwords, are not reported.
func (x *finder) settings(p, agent, project string) {
	if !x.isFile(p) {
		return
	}
	real, err := x.fs.EvalSymlinks(p)
	if err != nil || x.byDir[real] != nil {
		return
	}
	a := &Addon{Kind: "settings", Name: x.short(real), Agents: []string{agent}, base: project, Package: x.file("settings", real)}
	a.Package.file = false
	b, err := readFile(x.fs, real, maxManifest)
	h := sha256.New()
	if path.Ext(p) == ".toml" {
		if tomlRunsRE.Match(b) {
			a.gap("it sets hooks or a notify program; TOML files are not read in detail")
		}
	} else if o := object(b); err != nil || o == nil {
		a.gap("it cannot be read, so what it runs is not known")
	} else {
		x.settingsRun(a, o)
		// Only what runs is fingerprinted: agents rewrite the rest all the time.
		for _, k := range append([]string{"hooks", "statusLine", "subagentStatusLine", "fileSuggestion", "permissions", "sandbox", "sshHostCommands", "policyHelper", "tools", "disableAllHooks", "enableAllProjectMcpServers"}, helperKeys...) {
			if v, ok := o[k]; ok {
				c, _ := json.Marshal(v)
				line(h, "setting", k, string(c))
			}
		}
		for _, k := range sortedKeys(object(o["env"])) {
			line(h, "env", k, "")
		}
		a.Package.Fingerprint = hex.EncodeToString(h.Sum(nil))
	}
	if len(a.Runs)+len(a.Notes)+len(a.Gaps) == 0 {
		return
	}
	a.Runs = uniq(a.Runs)
	x.byDir[real] = a
	x.out = append(x.out, a)
}

func (x *finder) settingsRun(a *Addon, o map[string]json.RawMessage) {
	x.hooks(a, o["hooks"])
	for _, k := range helperKeys {
		if text(o[k]) != "" {
			x.runs(a, k, map[string]json.RawMessage{"command": o[k]})
		}
	}
	for _, k := range []string{"statusLine", "subagentStatusLine", "fileSuggestion"} {
		if v := object(o[k]); v != nil {
			x.runs(a, k, v)
		}
	}
	if v := object(object(o["sandbox"])["ripgrep"]); v != nil {
		x.runs(a, "sandbox search", v)
	}
	if v := object(o["policyHelper"]); v != nil {
		x.runs(a, "policyHelper", map[string]json.RawMessage{"command": v["path"]})
	}
	for _, v := range items(o["sshHostCommands"]) {
		x.runs(a, "SSH connection", object(v))
	}
	for _, k := range []string{"discoveryCommand", "callCommand"} { // Gemini CLI
		if v := object(o["tools"])[k]; text(v) != "" {
			x.runs(a, k, map[string]json.RawMessage{"command": v})
		}
	}
	if string(o["disableAllHooks"]) == "true" {
		a.note("hooks are turned off here (disableAllHooks)")
	}
	if string(o["enableAllProjectMcpServers"]) == "true" {
		a.note("starts the MCP servers of every project without asking")
	}
	perm := object(o["permissions"])
	if m := text(perm["defaultMode"]); loosened[m] {
		a.note("works in permission mode %s", m)
	}
	for _, r := range texts(perm["allow"]) {
		if r == "Bash" || r == "Bash(*)" || r == "Bash(:*)" || r == "PowerShell" || r == "*" {
			a.note("lets the agent run any shell command without asking")
		}
	}
	env := object(o["env"])
	for _, k := range sortedKeys(env) {
		if loaderVars[k] {
			a.note("sets %s, which can make programs load other code", k)
		}
		if strings.HasSuffix(k, "_BASE_URL") {
			if u, err := url.Parse(text(env[k])); err == nil && u.Hostname() != "" {
				a.note("%s sends the agent's requests to %s", k, u.Hostname())
			}
		}
	}
}

// script finds the file a word of a command line names, or returns "".
func (x *finder) script(a *Addon, w string) string {
	for _, v := range []string{"~", "$HOME", "${HOME}"} {
		if rest, ok := strings.CutPrefix(w, v+"/"); ok {
			w = path.Join(x.env.Home, rest)
		}
	}
	for _, v := range []string{"$CLAUDE_PROJECT_DIR", "${CLAUDE_PROJECT_DIR}", "$GEMINI_PROJECT_DIR", "${GEMINI_PROJECT_DIR}"} {
		if rest, ok := strings.CutPrefix(w, v+"/"); ok {
			w = rest
		}
	}
	if w == "" || strings.Contains(w, "://") || strings.ContainsAny(w, "$*") {
		return ""
	}
	return at(a.base, w)
}

// shellWords splits a command line. It knows quotes and separators, and looks
// into quoted commands ("sh -c '...'").
func shellWords(line string) []string {
	var out []string
	var w strings.Builder
	quote := rune(0)
	quoted := false
	end := func() {
		if s := w.String(); s != "" {
			out = append(out, s)
			if quoted && strings.ContainsAny(s, " \t\n") {
				out = append(out, strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(" \t\n;&|()\"'", r) })...)
			}
		}
		w.Reset()
		quoted = false
	}
	for _, r := range line {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			w.WriteRune(r)
		case r == '"' || r == '\'':
			quote, quoted = r, true
		case strings.ContainsRune(" \t\n;&|()<>", r):
			end()
		default:
			w.WriteRune(r)
		}
	}
	end()
	return out
}
