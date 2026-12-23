package sbom

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"
)

// The orders were checked against dpkg, apk, npm's semver and pip.
func TestVersionOrder(t *testing.T) {
	for typ, list := range map[string]string{
		"npm":  "0.9.9 1.0.0-0 1.0.0-alpha 1.0.0-alpha.1 1.0.0-alpha.beta 1.0.0-rc.2 1.0.0-rc.11 1.0.0 1.0.1 1.10.0 99999999999999999999999.0.0",
		"pypi": "1.0.dev1 1.0a1.dev1 1.0a1 1.0a1.post1 1.0b2 1.0rc1 1.0 1.0+abc 1.0+1 1.0.post1.dev1 1.0-1 1.0.1 1.10 1!0.1",
		"deb":  "1.0~rc1-1 1.0-0 1.0-1~deb12u1 1.0-1 1.0-1+b1 1.0-1+deb13u1 1.0a-1 1.0+x-1 1.0.1-1 1.2-1 1.10-1 1:0.1-1",
		"apk":  "1.05-r0 1.1_alpha1-r0 1.1_rc2-r0 1.1 1.1-r0 1.1-r2 1.1-r10 1.1_git2-r0 1.1_p1-r0 1.1a-r0 1.1.1-r0 1.10-r0",
	} {
		l := strings.Fields(list)
		for i := range l {
			for j := range l {
				want := 0
				if i < j {
					want = -1
				} else if i > j {
					want = 1
				}
				if c, ok := comparers[typ](l[i], l[j]); !ok || c != want {
					t.Errorf("%s: %s against %s gives %d", typ, l[i], l[j], c)
				}
			}
		}
		for _, bad := range []string{"", "latest", ":", "-", strings.Repeat("(", 999)} {
			if _, ok := comparers[typ](bad, "1.0.0"); ok && typ != "deb" {
				t.Errorf("%s: %q is taken for a version", typ, bad)
			}
		}
	}
	if c, _ := comparePython("1.0", "1.0.0"); c != 0 {
		t.Error("1.0 and 1.0.0 are the same in Python")
	}
}

func TestCVSS(t *testing.T) { // examples from the specification and NVD
	for v, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10,
		"CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N": 6.4,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H": 7.5,
		"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N": 0,
	} {
		if got, ok := cvss3(v); !ok || got != want {
			t.Errorf("%s: %v", v, got)
		}
	}
	if _, ok := cvss3("CVSS:3.1/AV:N"); ok {
		t.Error("half a vector has no score")
	}
}

type osvFiles map[string][]string

func (o osvFiles) open(name string) (io.ReaderAt, int64, error) {
	if o[name] == nil {
		return nil, 0, fs.ErrNotExist
	}
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for i, s := range o[name] {
		w, _ := z.Create(string(rune('a'+i)) + ".json")
		io.WriteString(w, s)
	}
	z.Close()
	return bytes.NewReader(b.Bytes()), int64(b.Len()), nil
}

func osvJSON(id, eco, name, rest string) string {
	return `{"id":"` + id + `","modified":"2026-12-01T00:00:00Z","summary":"about ` + id + `",` +
		`"affected":[{"package":{"ecosystem":"` + eco + `","name":"` + name + `"},` + rest + `}`
}

func TestCheckVulnerabilities(t *testing.T) {
	r := func(events string) string { return `"ranges":[{"type":"SEMVER","events":[` + events + `]}]}]` }
	db := osvFiles{
		"npm.zip": {
			osvJSON("GHSA-a", "npm", "lib", r(`{"fixed":"2.0.0"},{"introduced":"0"}`)+`,"aliases":["CVE-1"],"database_specific":{"severity":"MODERATE"}`),
			osvJSON("GHSA-b", "npm", "lib", r(`{"introduced":"0"},{"fixed":"1.0.0"},{"introduced":"1.4.0"},{"last_affected":"1.4.9"}`)),
			osvJSON("GHSA-old", "npm", "lib", r(`{"introduced":"0"}`)+`,"withdrawn":"2026-01-01T00:00:00Z"`),
			osvJSON("MAL-1", "npm", "evil", `"versions":["1.0.0"]}]`),
			osvJSON("GHSA-c", "PyPI", "evil", r(`{"introduced":"0"}`)),
			osvJSON("GHSA-d", "npm", "odd", r(`{"introduced":"0"},{"fixed":"soon"}`)),
		},
		"PyPI.zip": {
			osvJSON("GHSA-p", "PyPI", "My_Lib", r(`{"introduced":"0"},{"fixed":"1.0"}`)+`,"aliases":["CVE-9"]`),
			osvJSON("PYSEC-p", "PyPI", "my-lib", r(`{"introduced":"0"},{"fixed":"1.0"}`)+`,"aliases":["CVE-9"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]`),
		},
		"Debian.zip": {
			osvJSON("DEBIAN-CVE-5", "Debian:13", "glibc", r(`{"introduced":"0"},{"fixed":"2.41-13"}`)+`,"upstream":["CVE-5"]`),
			osvJSON("DSA-1", "Debian:13", "glibc", r(`{"introduced":"0"},{"fixed":"2.41-13"}`)+`,"upstream":["CVE-5"]`),
			osvJSON("DSA-2", "Debian:13", "glibc", r(`{"introduced":"0"},{"fixed":"2.41-13"}`)+`,"upstream":["CVE-5","CVE-6"]`),
			osvJSON("DEBIAN-CVE-7", "Debian:12", "glibc", r(`{"introduced":"0"}`)),
		},
	}
	pk := func(dir, typ, name, version string) *Package {
		return &Package{Type: typ, Name: name, Version: version, Dir: dir}
	}
	libc := pk("7", "deb", "libc6", "2.41-12+b1")
	libc.distro, libc.release, libc.source, libc.sourceVersion = "debian", "13", "glibc", "2.41-12"
	apk := pk("8", "apk", "musl", "1.2-r0")
	apk.distro, apk.release = "alpine", "3.22.1"
	rep := &Report{Packages: map[string]*Package{"7": libc, "8": apk}, Results: []Result{{Reason: "x"}}}
	for _, p := range []*Package{pk("1", "npm", "lib", "1.5.0"), pk("2", "npm", "lib", "1.5.0"), pk("3", "npm", "lib", "2.0.0"),
		pk("4", "npm", "evil", "1.0.0"), pk("5", "npm", "odd", "1.0.0"), pk("6", "pypi", "my.lib", "0.9"), pk("9", "npm", "evil", ""), pk("10", "skill", "s", "")} {
		rep.Packages[p.Dir] = p
	}
	if err := rep.CheckVulnerabilities(db.open); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, v := range rep.Vulnerabilities {
		got = append(got, v.ID+" "+v.Severity+" "+v.Fixed+" "+strings.Join(v.Packages, ","))
	}
	want := []string{"MAL-1 critical  4", "GHSA-p critical 1.0 6", "GHSA-a medium 2.0.0 1,2", "DEBIAN-CVE-5 unknown 2.41-13 7", "DSA-2 unknown 2.41-13 7"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if !rep.Vulnerabilities[0].Malicious || rep.Checked.Packages != 7 || rep.Checked.Newest.IsZero() {
		t.Errorf("%+v", rep.Checked)
	}
	for _, g := range []string{"odd@1.0.0: its version cannot be compared", "1 package not checked: Alpine.zip", "1 package: have no known version", "1 server not checked"} {
		if !has(rep.Checked.Gaps, g) {
			t.Errorf("no gap %q in %q", g, rep.Checked.Gaps)
		}
	}
	var out bytes.Buffer
	if err := rep.WriteCycloneDX(&out, time.Unix(0, 0), ""); err != nil || !json.Valid(out.Bytes()) || !strings.Contains(out.String(), `"id": "MAL-1"`) {
		t.Errorf("%v %s", err, out.String())
	}
}

// A damaged database must not look like "nothing found".
func TestHostileDatabase(t *testing.T) {
	check := func(open func(string) (io.ReaderAt, int64, error)) error {
		rep := &Report{Packages: map[string]*Package{"1": {Type: "npm", Name: "lib", Version: "1.0.0", Dir: "1"}}}
		return rep.CheckVulnerabilities(open)
	}
	for _, s := range []string{"{", `[]`, `{"affected":7}`, ""} {
		if check(osvFiles{"npm.zip": {s}}.open) == nil {
			t.Errorf("%q is accepted", s)
		}
	}
	if check(osvFiles{"npm.zip": {}}.open) == nil {
		t.Error("an empty database is accepted")
	}
	if check(func(string) (io.ReaderAt, int64, error) { return strings.NewReader("no zip"), 6, nil }) == nil {
		t.Error("a file that is no zip is accepted")
	}
	if err := check(func(string) (io.ReaderAt, int64, error) { return nil, 0, errors.New("x") }); err != nil {
		t.Error("a missing database is a gap, not an error")
	}
	odd := osvJSON("GHSA-\\u001b[2J", "npm", "lib", `"versions":["1.0.0"]}]`)
	if err := check(osvFiles{"npm.zip": {odd, `{"id":"X","affected":[{"ranges":[{"events":[{},{"introduced":""}]}]}]}`}}.open); err != nil {
		t.Error(err)
	}
}

// Malware has to be found before its first start.
func TestNotDownloaded(t *testing.T) {
	m := newMachine(t)
	srv := func(cmd string, args ...string) Server {
		return Server{ID: cmd, Name: "server", Command: cmd, Args: args}
	}
	rep := Scan(Host(), Env{Home: m.home}, []Server{srv("npx", "-y", "Evil-mcp"), srv("npx", "-y", "nice@npm:evil@1.0.0"), srv("npx", "-y", "hacked"), srv("npx", "hacked@2.0.0"), srv("npx", "hacked@1.0.0"),
		srv("npx", "good"), srv("npx", "git+https://u:canary_1@host/x.git"), srv("npx", "--//r/:_authToken", "canary_2", "evil"), srv("npx", "--package", "evil", "--odd", "run"),
		srv("uvx", "--with", "Evil.Py", "tool"), srv("pipx", "run", "evil_py==1.0"), srv("uv", "run", "--with", "evil-py>=1", "x.py"), srv("uvx", "--from", "git+https://canary_3@h/x", "x")})
	every := `"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]`
	db := osvFiles{
		"npm.zip": {
			osvJSON("MAL-1", "npm", "evil", every),
			osvJSON("MAL-2", "npm", "hacked", `"versions":["1.0.0"]}]`),
			osvJSON("GHSA-1", "npm", "good", every),
			osvJSON("MAL-3", "npm", "Evil-mcp", every),
		},
		"PyPI.zip": {osvJSON("MAL-4", "PyPI", "evil-py", every)},
	}
	if err := rep.CheckVulnerabilities(db.open); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, v := range rep.Vulnerabilities {
		var l []string
		for _, d := range v.Packages {
			l = append(l, rep.Planned[d].Label())
		}
		kind := "malware"
		if v.Possible {
			kind = "perhaps"
		}
		if v.Malicious == v.Possible || !v.Planned {
			t.Errorf("%+v", v)
		}
		got = append(got, v.ID+" "+kind+" "+strings.Join(l, ","))
	}
	slices.Sort(got)
	want := []string{"MAL-1 malware evil,evil@1.0.0", "MAL-2 malware hacked@1.0.0", "MAL-2 perhaps hacked", "MAL-3 malware Evil-mcp", "MAL-4 malware Evil.Py,evil-py,evil_py@1.0"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	for _, g := range []string{"only the packages named", "as malware only", "3 packages not downloaded yet and given as an address"} {
		if !has(rep.Checked.Gaps, g) {
			t.Errorf("no gap %q in %q", g, rep.Checked.Gaps)
		}
	}
	var out bytes.Buffer
	rep.WriteCycloneDX(&out, time.Unix(0, 0), m.home)
	if s := out.String(); strings.Contains(s, "canary") || !strings.Contains(s, "Remove the server before it starts") {
		t.Error(s)
	}
	for d, p := range rep.Planned {
		if strings.Contains(d+p.Name, "canary") {
			t.Errorf("a password is shown: %q", d)
		}
	}
	for _, v := range rep.Vulnerabilities {
		if len(v.Packages) == 0 {
			t.Error("a finding without a package")
		}
	}
}
