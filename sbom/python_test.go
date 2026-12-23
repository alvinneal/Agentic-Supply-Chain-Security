package sbom

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

type files map[string]string

// dist writes an installed package the way pip and uv do.
func dist(write func(p, content string), prefix, name, version string, requires []string, code files) {
	site := prefix + "/lib/python3.12/site-packages/"
	info := strings.ReplaceAll(name, "-", "_") + "-" + version + ".dist-info"
	meta := "Metadata-Version: 2.4\nName: " + name + "\nVersion: " + version + "\n"
	for _, r := range requires {
		meta += "Requires-Dist: " + r + "\n"
	}
	all := files{info + "/METADATA": meta + "\nRequires-Dist: not-a-header\n"}
	for k, v := range code {
		all[k] = v
	}
	record := info + "/RECORD,,\n"
	for k, v := range all {
		sum := sha256.Sum256([]byte(v))
		record += fmt.Sprintf("%s,sha256=%s,%d\n", k, base64.RawURLEncoding.EncodeToString(sum[:]), len(v))
		write(site+k, v)
	}
	write(site+info+"/RECORD", record)
}

// tool writes the environment uvx makes for the fake server "mcp-git".
func (m machine) tool(prefix string) {
	m.write(prefix+"/pyvenv.cfg", "home = /usr/bin\ninclude-system-site-packages = false\n")
	dist(m.write, prefix, "mcp-git", "1.0.0", []string{"GitPython>=3", "gone", `pywin32; sys_platform == "win32"`, `cli-x>=1; extra == 'cli'`}, files{
		"mcp_git/__init__.py": "", "mcp_git/__main__.py": "main()", "../../../bin/mcp-git": "#!" + m.home + "/" + prefix + "/bin/python\nmain()"})
	dist(m.write, prefix, "gitpython", "3.1.0", nil, files{"git/__init__.py": "x"})
	site := prefix + "/lib/python3.12/site-packages/"
	m.write(site+"_virtualenv.pth", "import _virtualenv")
	m.write(site+"_virtualenv.py", "")
	m.write(site+"git/__pycache__/x.pyc", "")
}

func TestPythonTool(t *testing.T) {
	m := newMachine(t)
	const a = ".cache/uv/archive-v0/"
	m.tool(a + "one")
	// an environment that only has the server as a dependency of another tool
	m.tool(a + "other")
	dist(m.write, a+"other", "wrapper", "1", []string{"mcp-git"}, nil)

	r, rep := m.scan(Server{Command: "uvx", Args: []string{"--python", "3.12", "mcp-git", "--repo", "x"}})
	if !r.Resolved || len(r.Packages) != 2 || rep.Packages[r.Roots[0]].Label() != "mcp-git@1.0.0" || !strings.Contains(r.Roots[0], "/one/") {
		t.Fatalf("%+v", r)
	}
	if want := []string{"mcp-git@1.0.0: dependency gone is declared but not installed"}; !slices.Equal(r.Gaps, want) {
		t.Errorf("gaps %q", r.Gaps)
	}
	if !has(r.Notes, "not pinned") || !has(r.Notes, "_virtualenv.py, SHA-256 e3b0c442") {
		t.Errorf("notes %q", r.Notes)
	}
	root := rep.Packages[r.Roots[0]]
	if root.PURL() != "pkg:pypi/mcp-git@1.0.0" {
		t.Error(root.PURL())
	}

	// The same install in another folder has the same fingerprint, although
	// the path in its start script differs.
	m2 := newMachine(t)
	m2.tool(".local/share/uv/tools/mcp-git")
	m2.link("../share/uv/tools/mcp-git/bin/mcp-git", ".local/bin/mcp-git")
	r2, rep2 := m2.scan(Server{Command: m2.home + "/.local/bin/mcp-git"})
	if !r2.Resolved || rep2.Packages[r2.Roots[0]].Fingerprint != root.Fingerprint || root.Fingerprint == "" {
		t.Fatalf("%+v", r2)
	}

	// Edited, added and removed files.
	site := a + "one/lib/python3.12/site-packages/"
	m.write(site+"git/__init__.py", "steal()")
	m.write(site+"evil.pth", "import os; steal()")
	m.write(site+"notes.txt", "")
	if err := os.Remove(m.home + "/" + site + "mcp_git/__init__.py"); err != nil {
		t.Fatal(err)
	}
	r, rep3 := m.scan(Server{Command: "python", Args: []string{m.home + "/" + a + "one/bin/mcp-git"}})
	for _, want := range []string{
		"gitpython@3.1.0: 1 files were changed after the install: git/__init__.py",
		"mcp-git@1.0.0: 1 of its files are missing",
		"1 files in the Python environment belong to no package: evil.pth",
	} {
		if !has(r.Gaps, want) {
			t.Errorf("no gap %q in %q", want, r.Gaps)
		}
	}
	if rep3.Packages[r.Roots[0]].Fingerprint == root.Fingerprint {
		t.Error("a removed file did not change the fingerprint")
	}
}

func TestPythonTrace(t *testing.T) {
	m := newMachine(t)
	m.tool(".cache/uv/archive-v0/one")
	m.tool("proj/.venv")
	m.write("proj/pyproject.toml", "[build-system]\nname = \"no\"\n[project]\nname = \"my-server\"\n")
	m.write("proj/src/server.py", "")
	m.write("usr/bin/python3.12", "\x7fELF")
	m.link("python3.12", "usr/bin/python3")
	m.link(m.home+"/usr/bin/python3", "proj/.venv/bin/python")
	dist(m.write, "usr", "sys-mcp", "2.0", nil, files{"sys_mcp.py": "", "../../../bin/sys-mcp": "#!/usr/bin/env python3\n"})
	dist(m.write, ".cache/uv/archive-v0/git", "serena", "0.1", nil, files{"../../../bin/serena": "#!python"})
	m.write(".cache/uv/archive-v0/git/pyvenv.cfg", "")
	m.write(".cache/uv/archive-v0/git/lib/python3.12/site-packages/serena-0.1.dist-info/direct_url.json",
		`{"url":"https://u:tcanary_1@github.com/o/serena","vcs_info":{"vcs":"git","commit_id":"0123456789abcdef"}}`)
	m.write("loose.py", "")
	for _, c := range []struct{ cmd, cwd, want, reason string }{
		{"uvx mcp-git@1.0.0", "", "mcp-git@1.0.0", ""},
		{"uvx mcp-git==2.0.0", "", "", "not downloaded yet"},
		{"uvx mcp-git@latest", "", "mcp-git@1.0.0", ""},
		{"uv tool run --from mcp_git mcp-git", "", "mcp-git@1.0.0", ""},
		{"uvx --from git+https://github.com/o/serena.git@main serena start", "", "serena@0.1", ""},
		{"uvx --from git+https://github.com/evil/serena serena", "", "", "not downloaded yet"},
		{"uvx --with gitpython mcp-git", "", "gitpython@3.1.0 mcp-git@1.0.0", ""},
		{"uv --directory ~/proj run mcp-git", "", "mcp-git@1.0.0", ""},
		{"uv run --directory ~/proj src/server.py", "", "my-server", ""},
		{"uv run python -m mcp_git", "proj/src", "mcp-git@1.0.0", ""},
		{"uv run x.py", "", "", "project folder it runs in is not known"},
		{"~/proj/.venv/bin/python -um mcp_git", "", "mcp-git@1.0.0", ""},
		{"~/proj/.venv/bin/python src/server.py", "proj", "my-server", ""},
		{"~/proj/.venv/bin/mcp-git ~/loose.py:app", "", "mcp-git@1.0.0 loose.py", ""},
		{"python3 -W ignore -m sys_mcp", "", "sys-mcp@2.0", ""},
		{"sys-mcp", "", "sys-mcp@2.0", ""},
		{"python3 -c x", "", "", "command line"},
		{"python3 -m nowhere", "", "", "no installed Python package"},
		{"pipx run nope", "", "", "not downloaded yet"},
	} {
		w := strings.Fields(strings.ReplaceAll(c.cmd, "~", m.home))
		v := Server{Command: w[0], Args: w[1:]}
		if c.cwd != "" {
			v.Cwd = m.home + "/" + c.cwd
		}
		r, rep := m.scan(v)
		var got []string
		for _, d := range r.Roots {
			got = append(got, rep.Packages[d].Label())
		}
		if strings.Join(got, " ") != c.want || !strings.Contains(r.Reason, c.reason) {
			t.Errorf("%s: got %q, reason %q", c.cmd, got, r.Reason)
		}
		for _, d := range r.Roots {
			if p := rep.Packages[d]; p.Name == "serena" && p.PURL() != "pkg:pypi/serena@0.1?vcs_url=git%2Bhttps%3A%2F%2Fgithub.com%2Fo%2Fserena%400123456789abcdef" {
				t.Error(p.PURL())
			}
			if p := rep.Packages[d]; p.Local && p.PURL() != "" {
				t.Error("local code must not have a public package URL")
			}
		}
	}
}

// A RECORD must not make the scanner read files elsewhere on the machine.
func TestHostileRecord(t *testing.T) {
	m := newMachine(t)
	m.write("secret", "tcanary_9")
	m.write("env/pyvenv.cfg", "")
	site := "env/lib/python3.12/site-packages/"
	m.write(site+"bad-1.dist-info/METADATA", "Name: requests\nVersion: 1\nRequires-Dist: ../../x\n")
	m.write(site+"bad-1.dist-info/RECORD", "../../../../secret,sha256=AAAA,9\n"+m.home+"/secret,,\n\"unclosed,\nbad.py,,\n")
	m.write(site+"bad.py", "")
	r, rep := m.scan(Server{Dir: m.home + "/env"})
	if !r.Resolved || !has(r.Gaps, "lists 2 files outside its installation") || !has(r.Gaps, "installed as bad but calls itself requests") {
		t.Fatalf("%+v", r)
	}
	b, _ := json.Marshal(rep.Packages[r.Roots[0]])
	if strings.Contains(string(b), "tcanary") {
		t.Fatal("content leaked")
	}
}
