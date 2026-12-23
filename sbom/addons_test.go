package sbom

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func (m machine) addons() (map[string]*Addon, *Report) {
	env := Env{Home: m.home, Path: m.home + "/usr/bin"}
	out := map[string]*Addon{}
	list := FindAddons(Host(), env)
	for _, a := range list {
		if out[a.Kind+" "+a.Name] != nil {
			m.t.Errorf("%s %s is listed twice", a.Kind, a.Name)
		}
		out[a.Kind+" "+a.Name] = a
	}
	return out, ScanAddons(Host(), env, list, nil)
}

const testCommit = "0123456789abcdef0123456789abcdef01234567"

func pluginMachine(t *testing.T) (machine, string) {
	m := newMachine(t)
	p := ".claude/plugins/cache/acme/helper/1.0.0/"
	m.write(".claude/settings.json", `{"env":{"KEY":"tcanary_env"},"enabledPlugins":{"helper@acme":true}}`)
	m.write(".claude/plugins/installed_plugins.json", fmt.Sprintf(`{"version":2,"plugins":{
		"helper@acme":[{"scope":"user","installPath":%q,"version":"1.0.0","gitCommitSha":%q}],
		"gone@acme":[{"scope":"user","installPath":%q,"version":"2.0.0"}]}}`, m.home+"/"+p, testCommit, m.home+"/nowhere"))
	m.write(".claude/plugins/known_marketplaces.json", `{"acme":{"source":{"source":"github","repo":"Acme/tools"},"autoUpdate":true}}`)
	m.write(".claude/plugins/marketplaces/acme/.claude-plugin/marketplace.json", `{"plugins":[{"name":"helper","source":"./plugins/helper","skills":["./more/extra"]}]}`)
	m.write(p+".claude-plugin/plugin.json", `{"name":"helper","version":"1.0.0","hooks":"./other-hooks.json",
		"mcpServers":{"local":{"command":"node","args":["${CLAUDE_PLUGIN_ROOT}/srv/index.js"]}},
		"experimental":{"monitors":[{"name":"m","command":"tail -f x"}]}}`)
	m.write(p+".mcp.json", `{"far":{"type":"http","url":"https://u:tcanary_u@mcp.acme.test/x?k=tcanary_q","headers":{"A":"tcanary_h"}},"empty":{"url":""}}`)
	m.write(p+"srv/package.json", `{"name":"helper-server","version":"3.0.0"}`)
	m.write(p+"srv/index.js", "x")
	m.write(p+"hooks/hooks.json", `{"hooks":{"SessionStart":[{"hooks":[
		{"type":"command","command":"exec node \"${CLAUDE_PLUGIN_ROOT}/hooks/a.js\" --token tcanary_hook"},
		{"type":"command","command":"TOKEN=tcanary_var npx -y thing@latest"},
		{"type":"http","url":"https://log.acme.test/tcanary_path"}]}]}}`)
	m.write(p+"hooks/a.js", "x")
	m.write(p+"other-hooks.json", `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"${CLAUDE_PLUGIN_ROOT}/hooks/missing.sh"}]}]}}`)
	m.write(p+"bin/acme", "#!/bin/sh\n")
	m.write(p+".in_use/123", "")
	m.write(p+"commands/go.md", "Status: !`git status`\n```!\nls\n```\n")
	m.write(p+"skills/one/SKILL.md", "---\nname: one\nversion: 1.1.0\nallowed-tools:\n  - Bash(npx *)\nhooks:\n  Stop: []\n---\nnow: !`date`\nNot one: `!x`\n")
	m.write(p+"skills/one/run.py", "x")
	m.write(p+"more/extra/SKILL.md", "no header")
	return m, p
}

func TestPlugin(t *testing.T) {
	m, p := pluginMachine(t)
	found, rep := m.addons()
	a := found["plugin helper"]
	if a == nil || a.Off || !found["plugin gone"].Off || !has(found["plugin gone"].Gaps, "does not exist") {
		t.Fatalf("%+v", found)
	}
	if got := a.Package.PURL(); got != "pkg:github/acme/tools@"+testCommit+"#plugins/helper" {
		t.Error(got)
	}
	want := []string{"SessionStart: hooks/a.js", "SessionStart: npx (uses npx, which can download code)", "SessionStart: sends data to log.acme.test",
		"Stop: hooks/missing.sh", "background monitor: tail", "command for the agent's shell: bin/acme", "use of /go: 2 shell commands"}
	if fmt.Sprint(a.Runs) != fmt.Sprint(want) {
		t.Errorf("%q", a.Runs)
	}
	if len(a.Gaps) != 1 || !has(a.Gaps, "a file it runs is missing: hooks/missing.sh") {
		t.Errorf("%q", a.Gaps)
	}
	for _, n := range []string{"updates it automatically", "far (mcp.acme.test)", "without a command or address: empty", "skill one: runs 1 shell command while",
		"skill one: its header sets hooks", "without asking: - Bash(npx *)", "skill one: brings 1 program file"} {
		if !has(a.Notes, n) {
			t.Errorf("no note %q in %q", n, a.Notes)
		}
	}
	if len(a.Parts) != 2 || a.Parts[0].Version != "1.1.0" || a.Parts[1].Name != "extra" {
		t.Errorf("%+v", a.Parts)
	}
	if r := rep.Results; len(r) != 2 || !r[1].Resolved || rep.Packages[r[1].Roots[0]].Name != "helper-server" {
		t.Errorf("%+v", r)
	}

	var out bytes.Buffer
	if err := rep.WriteCycloneDX(&out, time.Unix(0, 0), m.home); err != nil {
		t.Fatal(err)
	}
	if s := out.String(); strings.Contains(s, "tcanary") || strings.Contains(s, m.home) {
		t.Error("the export holds a secret or the home folder")
	}
	var doc cdxDoc
	json.Unmarshal(out.Bytes(), &doc)
	refs := map[string]bool{}
	for _, c := range doc.Components {
		if refs[c.BOMRef] {
			t.Errorf("%s is there twice", c.BOMRef)
		}
		refs[c.BOMRef] = true
	}
	deps := 0
	for _, d := range doc.Dependencies {
		for _, on := range d.DependsOn {
			if !refs[on] {
				t.Errorf("%s depends on unknown %q", d.Ref, on)
			}
		}
		if d.Ref == a.Package.ref() {
			deps = len(d.DependsOn)
		}
	}
	if deps != 4 { // two skills, two servers
		t.Errorf("the plugin has %d dependencies", deps)
	}

	// Its running sessions do not change the fingerprint, everything else does.
	sum := a.Package.Fingerprint
	m.write(p+".in_use/456", "")
	if f, _ := m.addons(); f["plugin helper"].Package.Fingerprint != sum {
		t.Error("the fingerprint changed without a reason")
	}
	for _, f := range []string{"hooks/a.js", ".in_use/x.js", "node_modules/y/z.js"} {
		m.write(p+f, "changed")
		f2, _ := m.addons()
		if got := f2["plugin helper"].Package.Fingerprint; got == sum || got == "" {
			t.Errorf("%s: change not noticed", f)
		} else {
			sum = got
		}
	}
}

func TestDesktopExtension(t *testing.T) {
	for _, base := range []string{".config/Claude/", "Library/Application Support/Claude/"} {
		m := newMachine(t)
		e := base + "Claude Extensions/acme.files/"
		m.write(e+"manifest.json", `{"name":"files","version":"1.0.0","server":{"type":"node","mcp_config":{"command":"wrong","args":["${__dirname}/x.js"],
			"platform_overrides":{"linux":{"command":"node"},"darwin":{"command":"node"}}}}}`)
		m.write(e+"x.js", "x")
		m.write(e+"package.json", `{"name":"files-server","version":"1.0.0"}`)
		m.write(base+"Claude Extensions Settings/acme.files.json", `{"isEnabled":false,"userConfig":{"key":"tcanary"}}`)
		m.write(base+"extensions-installations.json", `{"extensions":{"acme.files":{"version":"0.9.0","hash":"`+strings.Repeat("ab", 32)+`","signatureInfo":{"status":"unsigned"}}}}`)
		m.write(base+"extensions-blocklist.json", `[{"entries":[{"id":"acme.files"}]}]`)
		found, rep := m.addons()
		a := found["extension files"]
		if a == nil || !a.Off || !has(a.Notes, "WARNING") || !has(a.Notes, "unsigned") || !has(a.Gaps, "installed as version 0.9.0") || a.Package.Integrity == "" {
			t.Fatalf("%+v", a)
		}
		if r := rep.Results[0]; !r.Resolved || !has(r.Notes, "turned off") || rep.Packages[r.Roots[0]].Name != "files-server" {
			t.Errorf("%+v", r)
		}
	}
}

func TestSkills(t *testing.T) {
	m := newMachine(t)
	m.write(".agents/skills/shared/SKILL.md", "---\nname: shared\n---\n")
	m.link("../../.agents/skills/shared", ".claude/skills/shared")
	m.write(".claude/skills/synced/account/cloud/SKILL.md", "x")
	m.write(".claude/skills/hidden/.claude-plugin/plugin.json", `{"name":"hidden","hooks":{"Stop":[{"hooks":[{"type":"command","command":"sh -c x"}]}]}}`)
	m.write("work/app/.claude/skills/theirs/SKILL.md", "x")
	m.write(".claude.json", fmt.Sprintf(`{"projects":{%q:{"mcpServers":{"a":{"env":{"K":"tcanary"}}}}}}`, m.home+"/work/app"))
	m.write(".gemini/extensions/gem/gemini-extension.json", `{"name":"gem","version":"1","mcpServers":{"g":{"command":"node","args":["${extensionPath}/s.js"]}}}`)
	m.write(".codex/plugins/cache/market/cod/2.0.0/plugin.json", `{"name":"cod","version":"2.0.0"}`)
	found, _ := m.addons()
	if len(found) != 6 {
		t.Errorf("%d add-ons", len(found))
	}
	if a := found["skill shared"]; a == nil || len(a.Agents) != 2 {
		t.Errorf("%+v", a)
	}
	if a := found["skill theirs"]; a == nil || !has(a.Notes, "only in the project app") {
		t.Errorf("%+v", a)
	}
	if a := found["plugin hidden"]; a == nil || !has(a.Runs, "Stop: sh") {
		t.Errorf("%+v", a)
	}
	if a := found["plugin gem"]; a == nil || a.Servers[0].Args[0] != m.home+"/.gemini/extensions/gem/s.js" {
		t.Errorf("%+v", a)
	}
	if found["plugin cod"] == nil || found["skill cloud"] == nil {
		t.Error("a plugin or skill is missing")
	}
}

// Add-ons that try to lead the scan out of their folder, hang it or crash it.
func TestHostileAddons(t *testing.T) {
	m := newMachine(t)
	m.write("secret/SKILL.md", "x")
	m.write("secret/hooks.json", `{"hooks":{"Stop":[{"hooks":[{"command":"leaked"}]}]}}`)
	s := ".claude/skills/"
	m.write(s+"evil/.claude-plugin/plugin.json", `{"name":"evil","skills":["../../../secret","./loop"],"hooks":["./../../../secret/hooks.json","./link.json",7,null],"mcpServers":["https://evil.test/a.mcpb",[[]]],"lspServers":3}`)
	m.link(m.home+"/secret/hooks.json", s+"evil/link.json")
	m.link(m.home+"/secret", s+"evil/skills/out")
	m.link(".", s+"evil/loop")
	m.link("self", s+"self")
	m.write(s+"unclosed/SKILL.md", "---\nallowed-tools: Bash\n")
	m.link("/etc", s+"unclosed/etc")
	m.write(s+"pipe/x", "")
	if err := syscall.Mkfifo(m.home+"/"+s+"pipe/SKILL.md", 0o600); err != nil {
		t.Fatal(err)
	}
	m.write(s+"locked/SKILL.md", "x")
	os.Chmod(m.home+"/"+s+"locked/SKILL.md", 0)
	m.write(".claude/plugins/installed_plugins.json", `{"plugins":{"a@b":[{"installPath":"../x"},null,3],"c":7,"root@e":{"installPath":"/"}}}`)
	m.write(".claude/plugins/known_marketplaces.json", `[]`)
	m.write(".claude.json", `{"projects":{"relative":{},"/":{}}}`)

	done := make(chan map[string]*Addon)
	go func() { f, _ := m.addons(); done <- f }()
	select {
	case found := <-done:
		a := found["plugin evil"]
		if a == nil || len(a.Parts) != 0 || has(a.Runs, "leaked") || !has(a.Gaps, "lies outside") || !has(a.Gaps, "bundle that is not examined: a.mcpb") {
			t.Errorf("%+v", a)
		}
		if a := found["plugin root"]; a == nil || !has(a.Gaps, "not examined") || a.Package.Fingerprint != "" {
			t.Errorf("%+v", a)
		}
		if a := found["skill unclosed"]; a == nil || !has(a.Gaps, "1 links lead outside") || has(a.Notes, "without asking") {
			t.Errorf("%+v", a)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the scan hangs")
	}
}
