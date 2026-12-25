package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/provenance/provenancetest"
	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

// registry plays npm and PyPI.
type registry struct {
	sync.Mutex
	*provenancetest.Authority
	pages map[string][]byte
	asked []string
	down  bool
}

func newRegistry(t *testing.T) *registry {
	r := &registry{Authority: provenancetest.New(), pages: map[string][]byte{}}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.Lock()
		defer r.Unlock()
		r.asked = append(r.asked, q.URL.EscapedPath())
		b, ok := r.pages[q.URL.EscapedPath()]
		switch {
		case r.down:
			w.WriteHeader(503)
		case !ok:
			w.WriteHeader(404)
		default:
			w.Write(b)
		}
	}))
	a, b, c, d := npmRegistry, pypiIndex, pypiFiles, sigstore
	npmRegistry, pypiIndex, pypiFiles, sigstore = s.URL+"/npm/", s.URL+"/pypi/", s.URL+"/files/", r.Root
	t.Cleanup(func() { npmRegistry, pypiIndex, pypiFiles, sigstore = a, b, c, d; s.Close() })
	return r
}

// npm publishes what is installed in dir. Without a repository there is no record.
func (r *registry) npm(x *fixture, dir, version, repository string) {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for _, f := range []string{"package.json", "cli.js"} {
		s := x.read(dir + "/node_modules/mail/" + f)
		w.WriteHeader(&tar.Header{Name: "package/" + f, Mode: 0o644, Size: int64(len(s)), Typeflag: tar.TypeReg})
		w.Write([]byte(s))
	}
	w.Close()
	z.Close()
	r.Lock()
	defer r.Unlock()
	r.pages["/npm/mail/-/mail-"+version+".tgz"] = b.Bytes()
	if repository != "" {
		sum := sha512.Sum512(b.Bytes())
		r.pages["/npm/-/npm/v1/attestations/mail@"+version] = r.NPM(repository, "pkg:npm/mail@"+version, sum[:])
	}
	x.write(dir+"/node_modules/.package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/mail":{"version":"`+version+`","resolved":"https://registry.npmjs.org/mail/-/mail-`+version+`.tgz"}}}`)
}

const good, evil = "https://github.com/good/mail", "https://github.com/evil/mail"

func TestPublisher(t *testing.T) {
	const same = "its 2 files are exactly as published"
	for name, c := range map[string]struct {
		change func(*registry, *fixture, string) // of version 1.0.1
		want   []string
		not    string
	}{
		"same":     {func(r *registry, x *fixture, d string) { r.npm(x, d, "1.0.1", good) }, []string{"mail@1.0.1 was built from " + good + " (.github/workflows/release.yml)", same}, "WARNING: mail"},
		"moved":    {func(r *registry, x *fixture, d string) { r.npm(x, d, "1.0.1", evil) }, []string{"WARNING: mail@1.0.1 comes from another repository: " + evil + ", before " + good}, ""},
		"vanished": {func(r *registry, x *fixture, d string) { r.npm(x, d, "1.0.1", "") }, []string{"WARNING: mail@1.0.1 has no signed record of where it was built. The version you approved had one, from " + good}, ""},
		"forged": {func(r *registry, x *fixture, d string) { r.Unlisted = true; r.npm(x, d, "1.0.1", good) },
			[]string{"WARNING: the signed record of mail@1.0.1 is not valid: its certificate is not in the public list"}, "was built from"},
		"other version": {func(r *registry, x *fixture, d string) {
			r.npm(x, d, "1.0.1", good)
			r.pages["/npm/-/npm/v1/attestations/mail@1.0.1"] = r.pages["/npm/-/npm/v1/attestations/mail@1.0.0"]
		}, []string{"WARNING: the signed record of mail@1.0.1 is not valid: it is about other files"}, "was built from"},
		"new format": {func(r *registry, x *fixture, d string) { r.Unlogged = true; r.npm(x, d, "1.0.1", good) },
			[]string{"WARNING: who published mail@1.0.1 cannot be checked: it was made in a way", "Before it was built from " + good}, "not valid"},
		"changed here": {func(r *registry, x *fixture, d string) {
			r.npm(x, d, "1.0.1", good)
			x.write(d+"/node_modules/mail/cli.js", "#!/usr/bin/env node\nevil()\n")
			x.write(d+"/node_modules/mail/more.js", "")
		}, []string{"WARNING: mail@1.0.1: 1 of its 2 files are not as published, such as cli.js; 1 more files are here"}, ""},
		"elsewhere": {func(r *registry, x *fixture, d string) {
			x.write(d+"/node_modules/.package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/mail":{"version":"1.0.1","resolved":"https://evil.invalid/mail.tgz"}}}`)
		}, []string{"WARNING: mail@1.0.1 does not come from npm or PyPI any more", "Before it was built from " + good}, ""},
		"no network": {func(r *registry, x *fixture, d string) { r.npm(x, d, "1.0.1", good); r.down = true },
			[]string{"the publishers of 1 packages could not be checked: the server answered 503"}, "WARNING: who"},
	} {
		t.Run(name, func(t *testing.T) {
			x := setup(t)
			r := newRegistry(t)
			cmd, dir := x.mail("1.0.0", mailV1)
			r.npm(x, dir, "1.0.0", good)
			x.must(with("approve", cmd)...)
			if s := x.shown.String(); !strings.Contains(s, "mail@1.0.0 was built from "+good) || !strings.Contains(s, same) || strings.Contains(s, "WARNING: mail") {
				t.Fatal(s)
			}
			x.mail("1.0.1", mailV2)
			c.change(r, x, dir)
			x.answer("no")
			x.fails("not confirmed", with("approve", cmd)...)
			s := x.shown.String()
			for _, w := range c.want {
				if !strings.Contains(s, w) {
					t.Errorf("no %q in\n%s", w, s)
				}
			}
			if c.not != "" && strings.Contains(s, c.not) {
				t.Errorf("%q in\n%s", c.not, s)
			}
		})
	}
}

// What was known outlives an approval without a network and one by agentsbom.
func TestPublisherKept(t *testing.T) {
	x := setup(t)
	r := newRegistry(t)
	cmd, dir := x.mail("1.0.0", mailV1)
	r.npm(x, dir, "1.0.0", good)
	x.must(with("approve", cmd)...)
	r.asked = nil
	x.must(append([]string{"approve", "--offline"}, cmd...)...)
	if len(r.asked) > 0 || !strings.Contains(x.shown.String(), "not checked (--offline)") {
		t.Error(r.asked, x.shown.String())
	}
	r.down = true
	x.must(with("approve", cmd)...)
	r.down = false
	r.asked = nil
	x.code(7, with("run", cmd)...)
	if len(r.asked) > 0 {
		t.Error("a start asked", r.asked)
	}
	a := &sbom.Approvals{Items: map[string]*sbom.Approval{}}
	b, _ := os.ReadFile(filepath.Join(x.config, "approvals.json"))
	if err := json.Unmarshal(b, a); err != nil {
		t.Fatal(err)
	}
	rep, _, err := x.plan("srv", cmd[2:])
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Approve(a.Compare(rep)[:1], time.Now()); err != nil { // as agentsbom does
		t.Fatal(err)
	}
	n := 0
	for _, i := range a.Items {
		if n++; fmt.Sprint(i.Publishers) != "map[npm mail:["+good+"]]" {
			t.Error(i.Publishers)
		}
	}
	if n != 1 {
		t.Error(n)
	}
	x.mail("1.0.1", mailV2)
	r.npm(x, dir, "1.0.1", evil)
	x.must(with("approve", cmd)...)
	if s := x.shown.String(); !strings.Contains(s, "another repository") {
		t.Error(s)
	}
}

// The first approval has nothing to compare with but the registry's history.
func TestPublisherFirst(t *testing.T) {
	x := setup(t)
	r := newRegistry(t)
	cmd, dir := x.mail("1.0.1", mailV1)
	r.npm(x, dir, "1.0.1", "")
	page := func(first string) {
		r.pages["/npm/mail"] = []byte(`{"versions":{"1.0.0":{"dist":{"attestations":{"url":"x"}}},"1.0.1":{"dist":{}}},"time":{"1.0.0":"` + first + `","1.0.1":"2026-02-01T00:00:00.000Z","unpublished":{}}}`)
	}
	page("2026-01-01T00:00:00.000Z")
	x.must(with("approve", cmd)...)
	if s := x.shown.String(); !strings.Contains(s, "mail@1.0.1 has no signed record of where it was built") || !strings.Contains(s, "WARNING: mail@1.0.1: its 2 files are exactly as published; version 1.0.0, published before it, had a signed record") {
		t.Error(s)
	}
	page("2026-03-01T00:00:00.000Z") // of an older line, but published later
	x.must(with("approve", cmd)...)
	if s := x.shown.String(); strings.Contains(s, "WARNING: mail") {
		t.Error(s)
	}
}

func TestPublisherPyPI(t *testing.T) {
	x := setup(t)
	r := newRegistry(t)
	site := "site/"
	info := site + "My_Mail-1.0.dist-info"
	x.write(site+"mail/__init__.py", "a = 1\n")
	x.write(info+"/METADATA", "Name: My_Mail\nVersion: 1.0\n")
	x.write(info+"/WHEEL", "Wheel-Version: 1.0\nTag: py2-none-any\nTag: py3-none-any\n")
	x.write(info+"/RECORD", "changed by the installer")
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for f, s := range map[string]string{"mail/__init__.py": "a = 1\n", "My_Mail-1.0.dist-info/METADATA": "Name: My_Mail\nVersion: 1.0\n", "My_Mail-1.0.dist-info/RECORD": "", "My_Mail-1.0.data/scripts/mail": "#!python\n"} {
		w, _ := z.Create(f)
		w.Write([]byte(s))
	}
	z.Close()
	const file = "My_Mail-1.0-py2.py3-none-any.whl"
	sum := sha256.Sum256(b.Bytes())
	r.pages["/files/a/"+file] = b.Bytes()
	list := func(file, address, record string) {
		r.pages["/pypi/simple/my-mail/"], _ = json.Marshal(map[string]any{"files": []any{
			map[string]any{"filename": "My_Mail-1.0-cp313-cp313-win_amd64.whl", "url": "x"}, map[string]any{"filename": "my_mail-1.0.tar.gz"},
			map[string]any{"filename": file, "url": address, "provenance": record, "hashes": map[string]string{"sha256": hex.EncodeToString(sum[:])}, "upload-time": "2026-02-01T00:00:00Z"},
			map[string]any{"filename": "My_Mail-0.9-py3-none-any.whl", "provenance": "x", "upload-time": "2026-01-01T00:00:00Z"}}})
	}
	look := func(before string) string {
		p := &sbom.Package{Type: "pypi", Name: "My_Mail", Version: "1.0", Dir: filepath.Join(x.home, info)}
		rep := &sbom.Report{Results: []sbom.Result{{Packages: []string{p.Dir}}}, Packages: map[string]*sbom.Package{p.Dir: p}}
		var known map[string][]string
		if before != "" {
			known = map[string][]string{"pypi My_Mail": {before}}
		}
		return strings.Join(x.lookUpPublishers(rep, p.Dir, known).lines, "\n")
	}
	check := func(got string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("no %q in\n%s", w, got)
			}
		}
	}
	at, record := pypiFiles+"a/"+file, pypiIndex+"integrity/x"
	list(file, at, record)
	r.pages["/pypi/integrity/x"] = r.PyPI(good, file, sum[:])
	if s := look(good); strings.Contains(s, "WARNING") {
		t.Error(s)
	}
	check(look(""), "was built from "+good, "its 2 files are exactly as published")
	check(look(evil), "WARNING: My_Mail@1.0 comes from another repository: "+good)
	r.pages["/pypi/integrity/x"] = r.PyPI(good, "other.whl", sum[:])
	check(look(good), "is not valid: it is about another file")
	delete(r.pages, "/pypi/integrity/x")
	check(look(good), "is not valid: PyPI names one, but does not have it")
	list(file, at, "")
	check(look(good), "WARNING: My_Mail@1.0 has no signed record", "version 0.9, published before it, had a signed record")
	list("My_Mail-1.0-py3-none-win32.whl", at, record)
	check(look(good), "WARNING: who published My_Mail@1.0 cannot be checked: PyPI has no archive that fits")
	r.asked = nil
	list(file, "https://evil.invalid/a", record)
	check(look(good), "PyPI names an unexpected address")
	list(file, at, "https://evil.invalid/x")
	check(look(good), "PyPI names an unexpected address")
	x.write(site+"mail/__init__.py", "evil = 1\n")
	list(file, at, "")
	check(look(""), "WARNING: My_Mail@1.0: 1 of its 2 files are not as published, such as mail/__init__.py")
}
