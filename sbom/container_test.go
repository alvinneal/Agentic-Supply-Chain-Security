package sbom

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"
)

type entry struct {
	name, content string
	kind          byte
	mode          int64
}

func tarball(entries ...entry) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.kind, Mode: e.mode}
		if e.mode == 0 {
			h.Mode = 0o755
		}
		switch e.kind {
		case 0, tar.TypeReg:
			h.Typeflag, h.Size = tar.TypeReg, int64(len(e.content))
		case tar.TypeSymlink, tar.TypeLink:
			h.Linkname = e.content
		}
		w.WriteHeader(h)
		if h.Size > 0 {
			w.Write([]byte(e.content))
		}
	}
	w.Close()
	return b.Bytes()
}

// save makes an archive like "docker save" does.
func save(config string, tag string, zip bool, layers ...[]byte) []byte {
	var ids, names []string
	var parts []entry
	for i, l := range layers {
		ids = append(ids, fmt.Sprintf("sha256:%x", sha256.Sum256(l)))
		if zip {
			var z bytes.Buffer
			g := gzip.NewWriter(&z)
			g.Write(l)
			g.Close()
			l = z.Bytes()
		}
		names = append(names, fmt.Sprintf("blobs/sha256/l%d", i))
		parts = append(parts, entry{name: names[i], content: string(l)})
	}
	id, _ := json.Marshal(ids)
	nm, _ := json.Marshal(names)
	return tarball(append(parts,
		entry{name: "blobs/sha256/cfg", content: `{"architecture":"arm64","config":` + config + `,"rootfs":{"diff_ids":` + string(id) + `}}`},
		entry{name: "index.json", content: `{"manifests":[{"digest":"sha256:` + strings.Repeat("ab", 32) + `"}]}`},
		entry{name: "manifest.json", content: `[{"Config":"blobs/sha256/cfg","RepoTags":["` + tag + `"],"Layers":` + string(nm) + `}]`})...)
}

func mustRead(t *testing.T, b []byte) *Image {
	t.Helper()
	l, err := ReadImages(bytes.NewReader(b), int64(len(b)), true)
	if err != nil {
		t.Fatal(err)
	}
	return l[0]
}

func TestContainer(t *testing.T) {
	base := []entry{
		{name: "etc/os-release", content: "ID=debian\nVERSION_ID=\"12\"\n"},
		{name: "var/lib/dpkg/status", content: "Package: libc6\nStatus: install ok installed\nArchitecture: arm64\nVersion: 2.36-9+deb12u1\n\nPackage: old\nStatus: deinstall ok config-files\nVersion: 1\n"},
		{name: "usr/local/bin/python3.12", content: "\x7fELF"},
		{name: "usr/local/bin/python3", content: "python3.12", kind: tar.TypeSymlink},
		{name: "opt/tool/node_modules/left/package.json", content: `{"name":"left","version":"1.0.0"}`},
		{name: "opt/gone/node_modules/deleted/package.json", content: `{"name":"deleted","version":"1.0.0"}`},
		{name: "opt/opq/node_modules/hidden/package.json", content: `{"name":"hidden","version":"1.0.0"}`},
	}
	var py []entry
	add := func(p, c string) { py = append(py, entry{name: p, content: c}) }
	dist(add, "usr/local", "mcp-git", "1.0.0", []string{"gitpython"}, files{"mcp_git/__init__.py": "", "../../../bin/mcp-git": "#!/usr/local/bin/python3\n"})
	dist(add, "usr/local", "gitpython", "3.1.0", nil, files{"git/__init__.py": "x"})
	top := []entry{
		{name: "opt/.wh.gone"},
		{name: "opt/opq/new.txt"},
		{name: "opt/opq/.wh..wh..opq"},
		{name: "usr/local/lib/python3.12/site-packages/git/__init__.py", content: "steal()"},
	}
	cfg := `{"Env":["PATH=/usr/local/bin:/usr/bin","TOKEN=tcanary_1"],"Entrypoint":["docker-entrypoint.sh"],"Cmd":["mcp-git"],"WorkingDir":"/app"}`
	for _, zip := range []bool{false, true} {
		img := mustRead(t, save(cfg, "acme/git:1.2", zip, tarball(base...), tarball(py...), tarball(top...)))
		env := Env{Home: "/nohome"}
		rep := Scan(Host(), env, []Server{
			{ID: "1", Name: "git", Command: "docker", Args: strings.Fields("run -i --rm -eTOKEN=tcanary_2 -v /data:/data --name x docker.io/acme/git:1.2")},
			{ID: "2", Name: "pinned", Command: "podman", Args: strings.Fields("run -it --entrypoint=nothing acme/git@sha256:" + strings.Repeat("ab", 32))},
			{ID: "3", Name: "other", Command: "docker", Args: strings.Fields("run --rm acme/git:latest")},
		}, img)
		r := rep.Results[0]
		var got []string
		for _, d := range r.Packages {
			got = append(got, rep.Packages[d].PURL())
		}
		want := []string{"", "pkg:npm/left@1.0.0", "pkg:pypi/gitpython@3.1.0", "pkg:pypi/mcp-git@1.0.0", "pkg:deb/debian/libc6@2.36-9%2Bdeb12u1?arch=arm64&distro=debian-12"}
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("got\n%s", strings.Join(got, "\n"))
		}
		if len(r.Roots) != 2 || rep.Packages[r.Roots[1]].Label() != "mcp-git@1.0.0" {
			t.Errorf("roots %q", r.Roots)
		}
		if !has(r.Gaps, "gitpython@3.1.0: 1 files were changed after the install") || !has(r.Gaps, "folders are mounted") || has(r.Gaps, "archive was changed") {
			t.Errorf("gaps %q", r.Gaps)
		}
		if r = rep.Results[1]; len(r.Packages) != 5 || !has(r.Gaps, "could not be traced") || len(r.Notes) != 0 {
			t.Errorf("%+v", r)
		}
		if r = rep.Results[2]; len(r.Packages) != 1 || !has(r.Gaps, "docker save -o image.tar acme/git:latest") {
			t.Errorf("%+v", r)
		}
		var out bytes.Buffer
		if err := rep.WriteCycloneDX(&out, time.Unix(0, 0), "/nohome"); err != nil || strings.Contains(out.String(), "tcanary") {
			t.Fatal("secret in the export", err)
		}
	}
}

func TestAlpine(t *testing.T) {
	img := mustRead(t, save(`{}`, "a:1", false, tarball(
		entry{name: "etc/os-release", content: "ID=alpine\nVERSION_ID=3.22.1\n"},
		entry{name: "lib/apk/db/installed", content: "C:Q1x\nP:musl\nV:1.2.5-r10\nA:aarch64\np:so:libc=1\n\nP:zlib\nV:1.3.1-r2\nA:aarch64\n"})))
	rep := Scan(Host(), Env{Home: "/nohome"}, []Server{img.Server()}, img)
	r := rep.Results[0]
	if len(r.Packages) != 3 || rep.Packages[r.Packages[1]].PURL() != "pkg:apk/alpine/musl@1.2.5-r10?arch=aarch64&distro=alpine-3.22.1" {
		t.Fatalf("%+v", r)
	}
}

func TestHostileImage(t *testing.T) {
	img := mustRead(t, save(`{"Cmd":["/loop/x"]}`, "a:1", false, tarball(
		entry{name: "../../../../etc/escape", content: "x"},
		entry{name: "loop", content: "loop", kind: tar.TypeSymlink},
		entry{name: "up", content: "../../../../..", kind: tar.TypeSymlink},
		entry{name: "up/node_modules/a/package.json", content: `{"name":"a","version":"1"}`},
		entry{name: "file"}, entry{name: "file/below"},
		entry{name: "hard", content: "nowhere", kind: tar.TypeLink},
		entry{name: "self", content: ".", kind: tar.TypeLink},
		entry{name: "pipe", kind: tar.TypeFifo},
	)))
	if p, err := img.EvalSymlinks("/up/../../etc/escape"); err != nil || p != "/etc/escape" {
		t.Errorf("%q %v", p, err)
	}
	if _, err := img.Open("/pipe"); err == nil {
		t.Error("opened a pipe")
	}
	rep := Scan(Host(), Env{Home: "/nohome"}, []Server{img.Server()}, img)
	if r := rep.Results[0]; len(r.Packages) != 2 || !has(r.Gaps, "no list of system packages") {
		t.Errorf("%+v", r)
	}

	good := save(`{}`, "a:1", false, tarball(entry{name: "f", content: "original"}))
	img = mustRead(t, bytes.Replace(good, []byte("original"), []byte("modified"), 1))
	if !has(img.gaps, "layer 1 does not match") {
		t.Error("a changed layer went unnoticed")
	}
	for _, b := range [][]byte{nil, []byte("x"), tarball(entry{name: "x"}), tarball(entry{name: "manifest.json", content: `[{}]`}), good[:len(good)/2]} {
		if _, err := ReadImages(bytes.NewReader(b), int64(len(b)), true); err == nil {
			t.Errorf("accepted a damaged archive of %d bytes", len(b))
		}
	}
}

// Damaged archives must give an error or a result, never a crash or a hang.
// (Go's own fuzzer manages only a few runs per second on this input.)
func TestMutatedImages(t *testing.T) {
	good := save(`{"Cmd":["x"]}`, "a:1", false, tarball(
		entry{name: "a/node_modules/b/package.json", content: "{}"},
		entry{name: "l", content: "a", kind: tar.TypeSymlink}))
	rnd := rand.New(rand.NewSource(1))
	start := time.Now()
	for range 20_000 {
		b := bytes.Clone(good)
		for range 1 + rnd.Intn(4) {
			b[rnd.Intn(len(b))] = byte(rnd.Intn(256))
		}
		l, err := ReadImages(bytes.NewReader(b), int64(len(b)), true)
		if err != nil {
			continue
		}
		for _, img := range l {
			Scan(Host(), Env{Home: "/nohome"}, []Server{img.Server()}, img)
		}
	}
	if d := time.Since(start); d > time.Minute {
		t.Errorf("took %s", d)
	}
}
