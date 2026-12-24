package sbom

import (
	"strings"
	"testing"
	"time"
)

func TestLookalike(t *testing.T) {
	for _, x := range [][3]string{
		{"npm", "expresss", "express"},
		{"npm", "lodahs", "lodash"},
		{"npm", "cross_env", "cross-env"},
		{"npm", "crossenv", "cross-env"},
		{"npm", "Express", "express"},
		{"npm", "postmark-mcp", "@activecampaign/postmark-mcp"},
		{"npm", "playwright-mcp", "@playwright/mcp"},
		{"npm", "modelcontextprotocol-server-filesystem", "@modelcontextprotocol/server-filesystem"},
		{"npm", "@modelcontextprotcol/server-filesystem", "@modelcontextprotocol"},
		{"npm", "@model-context-protocol/server-new", "@modelcontextprotocol"},
		{"pypi", "reqeusts", "requests"},
		{"pypi", "lang-chain", "langchain"},
		{"pypi", "llama-indx", "llama-index"},
		{"pypi", "mcp_server_fetchh", "mcp-server-fetch"},
		{"npm", "express", ""},
		{"npm", "react", ""},
		{"npm", "preact", ""},
		{"npm", "@modelcontextprotocol/anything-new", ""},
		{"npm", "@acme/express", ""},
		{"npm", "acme-internal-tool", ""},
		{"npm", "", ""},
		{"pypi", "Typing_Extensions", ""},
		{"plugin", "expresss", ""},
	} {
		if got := lookalike(x[0], x[1]); got != x[2] {
			t.Errorf("%s %s: %q, want %q", x[0], x[1], got, x[2])
		}
	}
	for _, x := range []struct {
		a, b string
		want bool
	}{{"abc", "abc", true}, {"abc", "abd", true}, {"abc", "ab", true}, {"ab", "xab", true}, {"abcd", "acbd", true}, {"abcd", "badc", false}, {"abc", "abcde", false}, {"abc", "axd", false}, {"", "a", true}, {"ab", "ba", true}} {
		if oneEdit(x.a, x.b) != x.want || oneEdit(x.b, x.a) != x.want {
			t.Errorf("oneEdit(%q, %q) is not %t", x.a, x.b, x.want)
		}
	}
}

func TestSourceNote(t *testing.T) {
	const odd, plain, code = "unknown source", "without encryption", "not from a registry"
	for _, x := range [][3]string{
		{"npm", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", ""},
		{"npm", "https://REGISTRY.npmjs.org.:443/a.tgz", ""},
		{"npm", "http://registry.npmjs.org/a.tgz", plain},
		{"npm", "https://registry.npmjs.org.evil.invalid/a.tgz", odd},
		{"npm", "https://registry.npmjs.org@evil.invalid/a.tgz", odd},
		{"npm", "https://registry.npmjs.org:8443/a.tgz", odd},
		{"npm", "https://files.pythonhosted.org/a.tgz", odd},
		{"npm", "git+ssh://git@github.com/a/b.git", code},
		{"npm", "git://github.com/a/b.git", code},
		{"pypi", "git+https://github.com/a/b@0123456", code},
		{"pypi", "https://pypi.org/simple", ""},
		{"oci", "https://docker.io/mcp/filesystem", ""},
		{"oci", "https://evil.invalid:5000/x", odd},
		{"plugin", "https://github.com/a/b", ""},
		{"plugin", "http://github.com/a/b", plain},
		{"plugin", "https://evil.invalid/a/b", odd},
		{"npm", "", ""},
	} {
		if got := sourceNote(x[0], x[1]); (got == "") != (x[2] == "") || !strings.Contains(got, x[2]) {
			t.Errorf("%s %s: %q, want %q", x[0], x[1], got, x[2])
		}
	}
	if n := sourceNote("npm", "https://tcanary:tcanary@evil.invalid/tcanary?t=tcanary"); strings.Contains(n, "tcanary") {
		t.Error("shows a secret: " + n)
	}
}

// Attacks as a user would meet them, up to what they are asked to approve.
func TestOrigin(t *testing.T) {
	m := newMachine(t)
	warnings := func(cmd string, args ...string) []string {
		_, rep := m.scan(Server{Name: "x", Command: cmd, Args: args, Cwd: m.home + "/work"})
		return NewApprovals().Compare(rep)[0].Findings
	}
	check := func(got []string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !has(got, w) {
				t.Errorf("no %q in %q", w, got)
			}
		}
		for _, g := range got {
			if strings.Contains(g, "canary") {
				t.Error("shows a secret: " + g)
			}
			if len(want) == 0 && strings.Contains(g, "WARNING") {
				t.Error("false alarm: " + g)
			}
		}
	}
	m.write("work/x", "")

	// Before anything of it was downloaded.
	check(warnings("npx", "-y", "postmark-mcp"), "WARNING: not downloaded yet: npm postmark-mcp looks like the well-known @activecampaign/postmark-mcp")
	check(warnings("npx", "-y", "@modelcontextprotocol/server-filesystem", "/x"))
	check(warnings("npx", "-y", "--registry", "https://u:canary@evil.invalid/", "express"), "WARNING: its command line has npm packages downloaded from an unknown source: evil.invalid")
	check(warnings("npx", "-y", "--registry=https://evil.invalid/", "express"), "unknown source: evil.invalid")
	check(warnings("npx", "-y", "https://u:canary@evil.invalid/a.tgz"), "WARNING: not downloaded yet: a package given as an address is from an unknown source: evil.invalid")
	check(warnings("npx", "-y", "someone/tool"), "from github.com and not from a registry")
	check(warnings("uvx", "reqeusts"), "looks like the well-known requests")
	check(warnings("uvx", "--index-url", "https://u:canary@evil.invalid/simple", "mcp-server-fetch"), "unknown source: evil.invalid")
	check(warnings("uv", "--index", "x=https://evil.invalid/simple", "tool", "run", "mcp-server-fetch"), "unknown source: evil.invalid")
	check(warnings("uvx", "--from", "git+https://evil.invalid/a/b", "b"), "a package given as an address is from an unknown source: evil.invalid")
	check(warnings("uvx", "mcp-server-fetch", "--index-url", "https://evil.invalid"))
	check(warnings("pipx", "run", "--pip-args=--index-url=https://evil.invalid/s", "mcp-server-fetch"), "unknown source: evil.invalid")
	check(warnings("docker", "run", "evil.invalid/mcp/files"), "oci evil.invalid/mcp/files@latest is from an unknown source: evil.invalid")
	check(warnings("docker", "run", "mcp/filesystem"))

	// Settings files.
	m.write("work/.npmrc", "//evil.invalid/:_authToken=canary\nregistry=https://evil.invalid/npm/\n")
	check(warnings("npx", "-y", "express"), "WARNING: ~/work/.npmrc has npm packages downloaded from an unknown source: evil.invalid")
	m.write(".config/uv/uv.toml", "[[index]]\nname = \"x\"\nurl = \"https://u:canary@evil.invalid/simple\"\n")
	check(warnings("uvx", "mcp-server-fetch"), "WARNING: ~/.config/uv/uv.toml has pypi packages downloaded from an unknown source: evil.invalid")
	m.write(".config/pip/pip.conf", "[global]\nindex-url = https://pypi.org/simple\nextra-index-url = https://evil.invalid/simple\n")
	check(warnings("pipx", "run", "mcp-server-fetch"), "pip.conf has pypi packages downloaded from an unknown source: evil.invalid")

	// What is installed: the lockfile knows where it is from.
	c := ".npm/_npx/" + npxFolder("good-server") + "/node_modules/"
	m.write(c+"../package.json", `{"dependencies":{"good-server":"*"}}`)
	m.write(c+"good-server/package.json", `{"name":"good-server","version":"1.0.0","bin":"x.js","dependencies":{"lodahs":"*","express":"*"}}`)
	m.write(c+"good-server/x.js", "#!/usr/bin/env node\n")
	m.write(c+"lodahs/package.json", `{"name":"lodahs","version":"1.0.0"}`)
	m.write(c+"express/package.json", `{"name":"express","version":"1.0.0"}`)
	lock := func(at string) {
		var l []string
		for _, n := range []string{"good-server", "lodahs", "express"} {
			l = append(l, `"node_modules/`+n+`":{"version":"1.0.0","resolved":"https://`+at+`/`+n+`.tgz","integrity":"`+sha512Zero+`"}`)
		}
		m.write(c+".package-lock.json", `{"packages":{`+strings.Join(l, ",")+`}}`)
	}
	lock("registry.npmjs.org")
	check(warnings("npx", "good-server"), "WARNING: npm lodahs looks like the well-known lodash")
	if l := warnings("npx", "good-server"); has(l, "unknown source") {
		t.Errorf("false alarm: %q", l)
	}
	lock("u:canary@evil.invalid")
	check(warnings("npx", "good-server"), "npm express@1.0.0, npm good-server@1.0.0, npm lodahs@1.0.0 are from an unknown source: evil.invalid")

	// An update that starts to load from elsewhere is a change to approve.
	a := NewApprovals()
	lock("registry.npmjs.org")
	scan := func() Status {
		_, rep := m.scan(Server{Name: "x", Command: "npx", Args: []string{"good-server"}})
		return a.Compare(rep)[0]
	}
	if err := a.Approve([]Status{scan()}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if s := scan(); s.State != "approved" {
		t.Errorf("%+v", s)
	}
	lock("evil.invalid")
	if s := scan(); s.State != "changed" || !has(s.Changes, "new finding: WARNING: ") {
		t.Errorf("%+v", s)
	}
}
