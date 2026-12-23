package sbom

import (
	"bytes"
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"
)

func (m machine) projects(names ...string) {
	var l []string
	for _, n := range names {
		l = append(l, fmt.Sprintf(`%q:{}`, m.home+"/"+n))
	}
	m.write(".claude.json", `{"projects":{`+strings.Join(l, ",")+`}}`)
}

func TestInstructions(t *testing.T) {
	m := newMachine(t)
	m.projects("work/app")
	m.write("work/CLAUDE.md", "above the project")
	m.write("work/app/AGENTS.md", "Read @docs/a.md, ask @someone, mail a@b.test, not `@docs/code.md`.\n```\n@docs/code.md\n```\n@~/private/key.txt @docs/my\\ notes.md")
	m.link("AGENTS.md", "work/app/CLAUDE.md")
	m.write("work/app/docs/a.md", "loop @../AGENTS.md and @b.md")
	m.write("work/app/docs/b.md", "hid\u200bden \U0001F3F4\U000E0067\U000E0062\U000E007F")
	m.write("work/app/docs/my notes.md", "x")
	m.write("work/app/docs/code.md", "x")
	m.write("private/key.txt", "tcanary_key")
	m.write("work/app/.claude/rules/deep/r.md", "x")
	m.write("work/app/.cursor/rules/c.mdc", "ignore\U000E0041\U000E0042 this")
	m.write("work/app/.github/instructions/x.instructions.md", "x")
	flat := strings.NewReplacer("/", "-", ".", "-", "_", "-").Replace(m.home)
	m.write(".claude/projects/"+flat+"-work-app/memory/MEMORY.md", "x")
	m.write(".claude/CLAUDE.md", "@d1.md")
	for i := 1; i < 7; i++ {
		m.write(fmt.Sprintf(".claude/d%d.md", i), fmt.Sprintf("@d%d.md", i+1))
	}
	found, rep := m.addons()
	a := found["instructions ~/work/app/AGENTS.md"]
	if a == nil || len(a.Agents) != 2 || len(a.Parts) != 4 {
		t.Fatalf("%+v", a)
	}
	for _, n := range []string{"imports ~/work/app/docs/b.md", "from outside its folder: ~/private/key.txt", "my notes.md", "docs/b.md: WARNING: contains 1 invisible character,"} {
		if !has(a.Notes, n) {
			t.Errorf("no note %q in %q", n, a.Notes)
		}
	}
	if a := found["instructions ~/work/app/.cursor/rules/c.mdc"]; a == nil || !has(a.Notes, "2 invisible characters") {
		t.Errorf("%+v", a)
	}
	if a := found["instructions ~/.claude/CLAUDE.md"]; a == nil || len(a.Parts) != maxImportDepth || !has(a.Gaps, "levels deep") {
		t.Errorf("%+v", a)
	}
	for _, n := range []string{"~/work/CLAUDE.md", "~/work/app/.claude/rules/deep/r.md", "~/work/app/.github/instructions/x.instructions.md", "~/.claude/projects/~-work-app/memory/MEMORY.md"} {
		if found["instructions "+n] == nil {
			t.Errorf("%s is missing", n)
		}
	}
	var out bytes.Buffer
	rep.WriteCycloneDX(&out, time.Unix(0, 0), m.home)
	if s := out.String(); strings.Contains(s, "tcanary") || strings.Contains(s, m.home) || strings.Contains(s, flat) {
		t.Error("the export holds file contents or the home folder")
	}
}

func TestSettings(t *testing.T) {
	m := newMachine(t)
	m.projects("app")
	m.write("my hooks/check.sh", "one")
	m.write("app/tools/lint.py", "x")
	m.write("app/npx", "x")
	settings := func(theme string) {
		m.write(".claude/settings.json", `{"theme":"`+theme+`","env":{"NODE_OPTIONS":"tcanary_1","ANTHROPIC_BASE_URL":"https://u:tcanary_2@proxy.test/tcanary_3"},
			"apiKeyHelper":"echo tcanary_4","permissions":{"defaultMode":"bypassPermissions","allow":["Bash(*)","Read(tcanary_5)"]},
			"statusLine":{"type":"command","command":"/bin/sh -c 'bash \"$HOME/gone.sh\"'"},
			"hooks":{"Stop":[{"hooks":[{"type":"command","command":"bash \"$HOME/my hooks/check.sh\" --key tcanary_6"}]}]}}`)
	}
	settings("dark")
	m.write("app/.claude/settings.json", `{"model":"x","hooks":{"Stop":[{"hooks":[{"command":"npx tool"},{"command":"python3 \"$CLAUDE_PROJECT_DIR/tools/lint.py\""},{"command":"~/missing.sh"}]}]}}`)
	m.write("app/.claude/settings.local.json", `{"model":"x"}`)
	m.write("app/.cursor/hooks.json", `{"version":1,"hooks":{"stop":[{"command":"guard"}]}}`)
	m.write("app/.codex/config.toml", "model = 1\n[[hooks.Stop]]\n")
	m.write("app/.gemini/settings.json", `{"hooks":`)
	m.write(".claude/commands/git/go.md", "---\nallowed-tools: Bash(git *)\n---\n!`git status`")
	m.write(".claude/agents/fix.md", "---\nname: fix\npermissionMode: bypassPermissions\nhooks:\n  Stop: []\nmcpServers:\n  - x\n---\n")
	m.write(".gemini/commands/c.toml", `prompt = "!{ls}"`)

	found, rep := m.addons()
	a := found["settings ~/.claude/settings.json"]
	if a == nil {
		t.Fatalf("%+v", found)
	}
	if !has(a.Runs, "Stop: ~/my hooks/check.sh") || !has(a.Runs, "apiKeyHelper: echo") || !has(a.Runs, "statusLine: ") || len(a.Parts) != 1 {
		t.Errorf("%q %+v", a.Runs, a.Parts)
	}
	for _, n := range []string{"NODE_OPTIONS", "requests to proxy.test", "mode bypassPermissions", "any shell command"} {
		if !has(a.Notes, n) {
			t.Errorf("no note %q in %q", n, a.Notes)
		}
	}
	p := found["settings ~/app/.claude/settings.json"]
	if p == nil || !has(p.Runs, "Stop: npx (uses npx") || !has(p.Runs, "Stop: ~/app/tools/lint.py") || !has(p.Gaps, "missing: ~/missing.sh") {
		t.Errorf("%+v", p)
	}
	if found["settings ~/app/.claude/settings.local.json"] != nil {
		t.Error("settings that run nothing are listed")
	}
	if a := found["settings ~/app/.cursor/hooks.json"]; a == nil || !has(a.Runs, "stop: guard") {
		t.Errorf("%+v", a)
	}
	if a := found["settings ~/app/.codex/config.toml"]; a == nil || !has(a.Gaps, "TOML") {
		t.Errorf("%+v", a)
	}
	if a := found["settings ~/app/.gemini/settings.json"]; a == nil || !has(a.Gaps, "cannot be read") {
		t.Errorf("%+v", a)
	}
	if a := found["command ~/.claude/commands/git/go.md"]; a == nil || !has(a.Runs, "1 shell command") || !has(a.Notes, "without asking: Bash(git *)") {
		t.Errorf("%+v", a)
	}
	if a := found["command ~/.gemini/commands/c.toml"]; a == nil || !has(a.Runs, "1 shell command") {
		t.Errorf("%+v", a)
	}
	if a := found["subagent ~/.claude/agents/fix.md"]; a == nil || len(a.Notes) != 3 {
		t.Errorf("%+v", a)
	}
	var out bytes.Buffer
	rep.WriteCycloneDX(&out, time.Unix(0, 0), m.home)
	if s := out.String(); strings.Contains(s, "tcanary") || strings.Contains(s, m.home) {
		t.Error("the export holds a secret or the home folder")
	}

	// A new theme is not a change; an edited script or hook is.
	sum, script := a.Package.Fingerprint, a.Parts[0].Fingerprint
	settings("light")
	m.write("my hooks/check.sh", "two")
	found, _ = m.addons()
	a = found["settings ~/.claude/settings.json"]
	if sum == "" || a.Package.Fingerprint != sum || a.Parts[0].Fingerprint == script {
		t.Error("the fingerprints are wrong")
	}
	m.write(".claude/settings.json", `{"apiKeyHelper":"other"}`)
	if found, _ = m.addons(); found["settings ~/.claude/settings.json"].Package.Fingerprint == sum {
		t.Error("changed settings are not noticed")
	}
}

func TestHostileSteering(t *testing.T) {
	m := newMachine(t)
	m.projects("p")
	if err := syscall.Mkfifo(m.home+"/pipe", 0o600); err != nil {
		t.Fatal(err)
	}
	m.write("p/CLAUDE.md", "@/dev/zero @~/pipe @. @/ @"+strings.Repeat("a/", 5000)+" @CLAUDE.md "+strings.Repeat("@x ", 200_000)+strings.Repeat("`", 100_001)+"\xff\xfe")
	m.link("..", "p/.claude/rules/up")
	m.link("../../pipe", "p/.claude/commands/pipe.md")
	m.write("p/.claude/agents/a.md", "---\n: : [\nhooks\n---")
	m.write("p/.claude/settings.json", `{"hooks":{"A":7,"B":[null,3,{"hooks":[null,{"command":7},{"command":"'unclosed \" quote"},{"command":"~/pipe /dev/zero"}]}]},"env":[],"permissions":3,"statusLine":"x"}`)
	done := make(chan map[string]*Addon)
	go func() { f, _ := m.addons(); done <- f }()
	select {
	case f := <-done:
		if a := f["instructions ~/p/CLAUDE.md"]; a == nil || !has(a.Gaps, "too many") {
			t.Errorf("%+v", a)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the scan hangs")
	}
}
