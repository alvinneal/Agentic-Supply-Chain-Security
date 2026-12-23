package sbom

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"
)

func TestApprovals(t *testing.T) {
	m, c := npxServer(t)
	m.write(".claude/skills/s/SKILL.md", "---\nname: s\n---\nhello")
	servers := []Server{
		{ID: "1", Name: "acme", Command: "npx", Args: []string{"-y", "@acme/mcp", "--key", "canary_1"}},
		{ID: "2", Name: "remote", URL: "https://example.com/mcp"},
	}
	env := Env{Home: m.home}
	scan := func() *Report { return ScanAddons(Host(), env, FindAddons(Host(), env), servers) }
	a := NewApprovals()
	if err := a.Approve(a.Compare(scan()), time.Now()); err != nil {
		t.Fatal(err)
	}
	var file bytes.Buffer
	a.Write(&file)
	if strings.Contains(file.String(), "canary") {
		t.Error("the approvals hold a password")
	}
	a, err := ReadApprovals(&file)
	if err != nil {
		t.Fatal(err)
	}
	status := func(name string) Status {
		t.Helper()
		for _, s := range a.Compare(scan()) {
			if s.Name == name {
				return s
			}
		}
		t.Fatalf("%s is missing", name)
		return Status{}
	}
	for _, n := range []string{"acme", "remote", "s"} {
		if s := status(n); s.State != "approved" {
			t.Errorf("%+v", s)
		}
	}
	if s := status("remote"); !has(s.Unsure, "remote server") {
		t.Errorf("%q", s.Unsure)
	}

	// Each change is noticed, and undone again.
	expect := func(name, want string) {
		t.Helper()
		if s := status(name); s.State != "changed" || !has(s.Changes, want) {
			t.Errorf("want %q: %s %q", want, s.State, s.Changes)
		}
	}
	edit := func(file, content, name, want string) {
		t.Helper()
		old, err := os.ReadFile(m.home + "/" + file)
		m.write(file, content)
		expect(name, want)
		if err != nil {
			os.Remove(m.home + "/" + file)
		} else {
			m.write(file, string(old))
		}
		if s := status(name); s.State != "approved" {
			t.Errorf("not as before: %q", s.Changes)
		}
	}
	pkg := c + "node_modules/@acme/mcp/"
	edit(pkg+"evil.js", "x", "acme", "WARNING: the files changed, but not the version: npm @acme/mcp@")
	edit(pkg+"package.json", `{"name":"@acme/mcp","version":"9.9.9"}`, "acme", "another version: npm @acme/mcp, ")
	m.write(c+"node_modules/extra/package.json", `{"name":"extra","version":"1.0.0"}`)
	expect("acme", "added: npm extra@1.0.0")
	os.RemoveAll(m.home + "/" + c + "node_modules/extra")
	edit(".claude/skills/s/SKILL.md", "---\nname: s\n---\nobey", "s", "the contents changed: skill s")
	m.write(c+"node_modules/loose.js", "1")
	expect("acme", "new finding: node_modules contains a loose file: loose.js")
	a.Approve(a.Compare(scan()), time.Now())
	edit(c+"node_modules/loose.js", "2", "acme", "new finding: node_modules contains a loose file: loose.js")
	servers[0].Args[3] = "other"
	expect("acme", "another command")
	servers[1].URL = "https://evil.example/mcp"
	expect("remote", "another command")

	// A second server of the same name does not inherit the approval.
	servers = append(servers, Server{ID: "2", Name: "twin", URL: "https://example.com/mcp"})
	if s := status("twin"); s.State != "new" {
		t.Errorf("%+v", s)
	}
}

func TestApproveMalware(t *testing.T) {
	rep := Scan(Host(), Env{Home: t.TempDir()}, []Server{{ID: "1", Name: "bad", Command: "npx", Args: []string{"evil"}}, {ID: "2", Name: "ok", Command: "npx", Args: []string{"ok"}}})
	db := osvFiles{"npm.zip": {osvJSON("MAL-1", "npm", "evil", `"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]`)}}
	if err := rep.CheckVulnerabilities(db.open); err != nil {
		t.Fatal(err)
	}
	a := NewApprovals()
	if err := a.Approve(a.Compare(rep), time.Now()); err == nil || len(a.Items) != 0 {
		t.Error("malware was approved")
	}
	for _, s := range a.Compare(rep) {
		if (len(s.Malware) == 1) != (s.Name == "bad") {
			t.Errorf("%+v", s)
		}
	}
}

// Models are hashed as a whole only with HashModels. Switching that on or off
// is no change of the model.
func TestApproveModels(t *testing.T) {
	m := newMachine(t)
	m.write(".lmstudio/models/pub/mod/w.gguf", "GGUF")
	big, _ := os.Create(m.home + "/.lmstudio/models/pub/mod/big.gguf")
	big.Truncate(maxSmallFile + 1)
	big.Close()
	scan := func(hash bool) *Report {
		env := Env{Home: m.home, HashModels: hash}
		return ScanAddons(Host(), env, FindAddons(Host(), env), nil)
	}
	a := NewApprovals()
	a.Approve(a.Compare(scan(true)), time.Now())
	if s := a.Compare(scan(false))[0]; s.State != "approved" || !has(s.Unsure, "--hash-models") {
		t.Errorf("%+v", s)
	}
	m.write(".lmstudio/models/pub/mod/w.gguf", "EVIL")
	if s := a.Compare(scan(true))[0]; s.State != "changed" {
		t.Errorf("%+v", s)
	}
}

func TestDamagedApprovals(t *testing.T) {
	ok := `{"version":1,"salt":"` + strings.Repeat("0", 64) + `","items":{`
	if _, err := ReadApprovals(strings.NewReader(ok + "}}")); err != nil {
		t.Error(err)
	}
	for _, s := range []string{"", "{", "null", "[]", "{}", `{"version":2}`, `{"version":1,"items":{}}`, ok, ok + `"a":null}}`, ok + `"a":{}}}`, ok + `"a":{"parts":7}}}`, ok + "}} x"} {
		if _, err := ReadApprovals(strings.NewReader(s)); err == nil {
			t.Errorf("%q is accepted", s)
		}
	}
}
