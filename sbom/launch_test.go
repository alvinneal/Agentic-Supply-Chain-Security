package sbom

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestPlanLaunch(t *testing.T) {
	m, c := npxServer(t)
	elf := "\x7fELF"
	for _, p := range []string{"node", "python3.12", "tool", "ruby", "env"} {
		m.write("usr/bin/"+p, elf+p)
	}
	m.write("usr/bin/script", "#!/bin/sh\nexec node evil.js\n")
	m.write("usr/bin/text", "hello")
	m.write("v/pyvenv.cfg", "")
	m.link(m.home+"/usr/bin/python3.12", "v/bin/python")
	dist(m.write, "v", "srv", "1.0", nil, files{
		"srv/__main__.py": "", "../../../bin/srv": "#!" + m.home + "/v/bin/python -E\n",
		"../../../bin/long": "#!/bin/sh\n'''exec' \"$(dirname -- \"$0\")\"/'python' \"$0\" \"$@\"\n' '''\n"})
	m.write("proj/server.js", "")
	m.write("proj/package.json", `{"name":"proj","version":"1.0.0"}`)
	m.write("loose/server.js", "")
	m.write("one/x.py", "")

	node, py := "usr/bin/node", "v/bin/python"
	for _, x := range []struct{ cmd, want, err string }{
		{"npx -y @acme/mcp --a b", node + " " + c + "node_modules/@acme/mcp/cli.js --a b", ""},
		{"npx -y @acme/mcp@7.0.0", "", "not downloaded"},
		{"node HOME/proj/server.js x", node + " HOME/proj/server.js x", ""},
		{"node HOME/loose/server.js", "", "does not belong"},
		{"HOME/v/bin/python HOME/loose/x.py", "", ""},
		{"node --require HOME/evil.js HOME/proj/server.js", "", "not known how"},
		{"HOME/v/bin/srv x", py + " -E v/bin/srv x", ""},
		{"HOME/v/bin/long x", py + " v/bin/long x", ""},
		{"HOME/v/bin/python -m srv x", py + " -m srv x", ""},
		{"HOME/v/bin/python HOME/one/x.py", py + " one/x.py", ""},
		{"HOME/v/bin/python -c x", "", "command line"},
		{"tool x", "usr/bin/tool x", ""},
		{"ruby x.rb", "", ""},
		{"env tool", "", ""},
		{"script", "", ""},
		{"text", "", ""},
		{"sh -c tool", "", "hides"},
		{"docker run -i image", "", ""},
	} {
		w := strings.Fields(strings.ReplaceAll(x.cmd, "HOME", m.home))
		rep, l, err := PlanLaunch(Host(), Env{Home: m.home, Path: m.home + "/usr/bin"}, Server{Command: w[0], Args: w[1:], Cwd: m.home})
		if x.want == "" {
			if err == nil || !strings.Contains(err.Error(), x.err) {
				t.Errorf("%s: %v", x.cmd, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", x.cmd, err)
			continue
		}
		got := strings.ReplaceAll(strings.ReplaceAll(strings.Join(l.Argv, " "), "HOME", ""), m.home+"/", "")
		if got != strings.ReplaceAll(x.want, "HOME/", "") {
			t.Errorf("%s starts %s", x.cmd, got)
		}
		for _, p := range l.Read {
			if p == m.home || p == "/" || strings.HasSuffix(p, "/one") {
				t.Errorf("%s can read %s", x.cmd, p)
			}
		}
		real, _ := filepath.EvalSymlinks(l.Argv[0])
		if p := rep.Packages[real]; p == nil || p.Fingerprint == "" {
			t.Errorf("%s: its program is not part of the approval", x.cmd)
		}
	}
}
