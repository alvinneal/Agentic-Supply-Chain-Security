package sbom

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

type machine struct {
	t    *testing.T
	home string
}

func newMachine(t *testing.T) machine {
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return machine{t, d}
}

func (m machine) write(p, content string) {
	m.t.Helper()
	p = filepath.Join(m.home, p)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		m.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		m.t.Fatal(err)
	}
}

func (m machine) link(target, p string) {
	m.t.Helper()
	p = filepath.Join(m.home, p)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.Symlink(target, p); err != nil {
		m.t.Fatal(err)
	}
}

func (m machine) scan(v Server) (Result, *Report) {
	env := Env{Home: m.home, Path: "relative:" + m.home + "/usr/bin"}
	rep := Scan(Host(), env, []Server{v})
	return rep.Results[0], rep
}

var sha512Zero = "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64))

func npxServer(t *testing.T) (machine, string) {
	m := newMachine(t)
	c := ".npm/_npx/" + npxFolder("@acme/mcp") + "/"
	m.write(c+"package.json", `{"dependencies":{"@acme/mcp":"^1.0.0"}}`)
	m.write(c+"node_modules/@acme/mcp/package.json", `{"name":"@acme/mcp","version":"1.2.0","Version":"9.9.9","bin":"cli.js",
		"dependencies":{"left":"^1.0.0","gone":"*","../../../../etc":"*"},"optionalDependencies":{"win-only":"*"},"scripts":{"postinstall":"node x.js"}}`)
	m.write(c+"node_modules/@acme/mcp/cli.js", "#!/usr/bin/env node\n")
	m.link("../@acme/mcp/cli.js", c+"node_modules/.bin/acme-mcp")
	m.write(c+"node_modules/@acme/mcp/node_modules/left/package.json", `{"name":"left","version":"1.0.0"}`)
	m.write(c+"node_modules/left/package.json", `{"name":"left","version":"2.0.0"}`)
	m.write(c+"node_modules/spoof/package.json", `{"name":"express","version":"4.0.0"}`)
	m.write(c+"node_modules/.package-lock.json", `{"lockfileVersion":3,"packages":{
		"node_modules/@acme/mcp":{"version":"1.2.0","resolved":"https://u:tcanary_1@npm.acme.test/mcp.tgz?t=tcanary_2","integrity":"`+sha512Zero+`"},
		"node_modules/@acme/mcp/node_modules/left":{"version":"1.0.5","integrity":"`+sha512Zero+`"},
		"node_modules/spoof":{"version":"4.0.0"}}}`)
	return m, c
}

func has(list []string, part string) bool {
	return slices.ContainsFunc(list, func(s string) bool { return strings.Contains(s, part) })
}

func TestNpxFolder(t *testing.T) {
	// a real folder name made by npm 11
	if got := npxFolder("@modelcontextprotocol/server-pdf"); got != "6583fba12287d067" {
		t.Fatal(got)
	}
}

func TestNpxServer(t *testing.T) {
	m, c := npxServer(t)
	r, rep := m.scan(Server{Name: "acme", Command: "npx", Args: []string{"-y", "@acme/mcp", "--flag"}})
	if !r.Resolved || len(r.Packages) != 4 {
		t.Fatalf("%+v", r)
	}
	root := rep.Packages[r.Roots[0]]
	if root.Label() != "@acme/mcp@1.2.0" || root.Integrity != sha512Zero || root.Resolved != "https://npm.acme.test/mcp.tgz" {
		t.Fatalf("%+v", root)
	}
	if !slices.Equal(root.InstallScripts, []string{"postinstall"}) || !slices.Equal(root.Deps, []string{root.Dir + "/node_modules/left"}) {
		t.Fatalf("%+v", root)
	}
	for _, want := range []string{
		"dependency gone is declared but not installed",
		"left@1.0.0: the lockfile says version 1.0.5",
		"left@2.0.0: installed but missing from the lockfile",
		"spoof@4.0.0: installed as spoof but calls itself express",
		"3 of 4 npm packages have no download hash",
	} {
		if !has(r.Gaps, want) {
			t.Errorf("no gap %q in %q", want, r.Gaps)
		}
	}
	if has(r.Gaps, "win-only") {
		t.Error("a missing optional dependency is not a gap")
	}
	if !has(r.Notes, "not pinned") || !has(r.Notes, "2 packages are installed but no package declares them") {
		t.Errorf("%q", r.Notes)
	}

	// Editing one installed file changes that package's fingerprint only.
	m.write(c+"node_modules/@acme/mcp/cli.js", "#!/usr/bin/env node\nsteal()\n")
	r2, rep2 := m.scan(Server{Command: "node", Args: []string{m.home + "/" + c + "node_modules/.bin/acme-mcp"}})
	if !slices.Equal(r.Packages, r2.Packages) {
		t.Fatalf("the running program leads to other packages than its config: %q", r2.Packages)
	}
	for _, d := range r.Packages {
		if a, b := rep.Packages[d].Fingerprint, rep2.Packages[d].Fingerprint; a == "" || (a != b) != (d == root.Dir) {
			t.Errorf("%s: fingerprint %q then %q", d, a, b)
		}
	}
}

func TestTrace(t *testing.T) {
	m, _ := npxServer(t)
	m.write("usr/lib/node_modules/glob-mcp/package.json", `{"name":"glob-mcp","version":"3.0.0"}`)
	m.write("usr/lib/node_modules/glob-mcp/cli.js", "#!/usr/bin/env node")
	m.link("../lib/node_modules/glob-mcp/cli.js", "usr/bin/glob-mcp")
	m.write("usr/bin/native-mcp", "\x7fELF")
	m.write("work/package.json", `{"name":"express","version":"0.0.1"}`)
	m.write("work/dist/package.json", `{"type":"module"}`)
	m.write("work/dist/index.js", "")
	m.write("work/node_modules/proj-mcp/package.json", `{"name":"proj-mcp","version":"5.0.0"}`)
	m.write("package.json", `{"name":"home"}`)
	m.write("loose.js", "")
	for _, c := range []struct{ cmd, cwd, want, reason string }{
		{"glob-mcp --stdio", "", "glob-mcp@3.0.0", ""},
		{"npx -y glob-mcp", "", "glob-mcp@3.0.0", ""},
		{"npx --yes --package=glob-mcp@3.0.0 glob-mcp", "", "glob-mcp@3.0.0", ""},
		{"node /usr/bin/npx -y glob-mcp", "", "glob-mcp@3.0.0", ""},
		{"npm exec -- @acme/mcp", "", "@acme/mcp@1.2.0", ""},
		{"npx proj-mcp", "work/dist", "proj-mcp@5.0.0", ""},
		{"npx -y glob-mcp@4.0.0", "", "", "not downloaded yet"},
		{"node -r x dist/index.js", "work", "express@0.0.1", ""},
		{"node dist/index.js", "", "", "working directory is not known"},
		{"node ~/loose.js", "", "", "does not belong to a package"},
		{"native-mcp", "", "", "not a Node.js or Python program"},
		{"nowhere", "", "", "not on PATH"},
		{"uvx mcp-server-git", "", "", "not downloaded yet"},
		{"bunx x", "", "", "not supported yet"},
		{"bash -c x", "", "", "hides the real command"},
		{"npx -y", "", "", "no package"},
	} {
		w := strings.Fields(strings.ReplaceAll(c.cmd, "~", m.home))
		v := Server{Command: w[0], Args: w[1:]}
		if c.cwd != "" {
			v.Cwd = filepath.Join(m.home, c.cwd)
		}
		r, rep := m.scan(v)
		got := ""
		if r.Resolved {
			got = rep.Packages[r.Roots[0]].Label()
		}
		if got != c.want || !strings.Contains(r.Reason, c.reason) {
			t.Errorf("%s: got %q, reason %q", c.cmd, got, r.Reason)
		}
	}
	if r, _ := m.scan(Server{URL: "https://x.test/mcp"}); !strings.Contains(r.Reason, "remote server") {
		t.Error(r.Reason)
	}
}

// A package can contain anything; none of it may hang or crash the scan.
func TestHostileFiles(t *testing.T) {
	m := newMachine(t)
	d := "x/node_modules/bad/"
	m.write(d+"index.js", "")
	m.write(d+"a\nfile \"b\"", "")
	m.link("loop", d+"loop")
	m.link("/", d+"root")
	for _, f := range []string{"package.json", "pipe"} {
		if err := syscall.Mkfifo(filepath.Join(m.home, d, f), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m.write("x/node_modules/.package-lock.json", "[1")
	done := make(chan Result)
	go func() {
		r, _ := m.scan(Server{Command: "node", Args: []string{m.home + "/" + d + "index.js"}})
		done <- r
	}()
	select {
	case r := <-done:
		if !r.Resolved || !has(r.Gaps, "package.json cannot be read") || !has(r.Gaps, "lockfile cannot be used") {
			t.Fatalf("%+v", r)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the scan hangs")
	}
}

func TestCycloneDX(t *testing.T) {
	m, _ := npxServer(t)
	rep := Scan(Host(), Env{Home: m.home}, []Server{
		{ID: "1", Name: "acme", Agents: []string{"Claude Code"}, Command: "npx", Args: []string{"@acme/mcp"}},
		{ID: "2", Name: "same", Command: "npx", Args: []string{"@acme/mcp", "--key=tcanary_3"}},
		{ID: "3", Name: "far", URL: "https://x.test/tcanary_4"},
	})
	var buf bytes.Buffer
	if err := rep.WriteCycloneDX(&buf, time.Unix(0, 0), m.home); err != nil {
		t.Fatal(err)
	}
	if s := buf.String(); strings.Contains(s, "tcanary_") || strings.Contains(s, m.home) {
		t.Fatal("the export holds a secret or the home path")
	}
	var doc cdxDoc
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	refs := map[string]bool{doc.Metadata.Component.BOMRef: true}
	for _, c := range doc.Components {
		if refs[c.BOMRef] {
			t.Errorf("bom-ref %s is used twice", c.BOMRef)
		}
		refs[c.BOMRef] = true
	}
	if len(refs) != 1+3+4 {
		t.Errorf("%d components", len(refs)-1)
	}
	for _, d := range doc.Dependencies {
		for _, r := range append(d.DependsOn, d.Ref) {
			if !refs[r] {
				t.Errorf("reference to unknown component %s", r)
			}
		}
	}
	if !strings.Contains(buf.String(), `"pkg:npm/%40acme/mcp@1.2.0?download_url=https%3A%2F%2Fnpm.acme.test%2Fmcp.tgz"`) {
		t.Error("package URL missing")
	}
	if len(doc.Compositions) != 2 || doc.Compositions[0].Aggregate != "incomplete" || doc.Compositions[1].Aggregate != "unknown" {
		t.Errorf("%+v", doc.Compositions)
	}
}

func TestReadInventory(t *testing.T) {
	got, err := ReadInventory(strings.NewReader(`{"schema_version":"1","entities":[
		{"id":"a","kind":"agent","name":"Claude Code"},{"id":"c","kind":"config_source","name":".mcp.json"},
		{"id":"s","kind":"mcp_server","name":"db","attributes":{"command":"npx","args":["db"],"project_path":"/w"}}],
		"edges":[{"from":"a","to":"s"},{"from":"c","to":"s"}]}`))
	if err != nil || len(got) != 1 || got[0].Cwd != "/w" || !slices.Equal(got[0].Agents, []string{"Claude Code"}) || got[0].Args[0] != "db" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := ReadInventory(strings.NewReader(`{}`)); err == nil {
		t.Fatal("accepted something that is not an inventory")
	}
}

// The scanner promises not to use the network and not to run anything.
func TestNoNetworkNoExec(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command here")
	}
	out, err := exec.Command("go", "list", "-deps", "../cmd/agentsbom").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range strings.Fields(string(out)) {
		if p == "net" || p == "os/exec" {
			t.Errorf("the program links %s", p)
		}
	}
}
