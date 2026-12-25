package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/provenance"
	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

// Where a package was built, checked when a server is approved. npm and PyPI
// keep a signed record of that for many packages. If somebody steals the account
// of a maintainer, the next version has no such record, or one that names another
// repository. A test replaces the addresses.
var (
	npmRegistry = "https://registry.npmjs.org/"
	pypiIndex   = "https://pypi.org/"
	pypiFiles   = "https://files.pythonhosted.org/"
	sigstore    = provenance.Sigstore
)

const (
	publisherTime = 30 * time.Second
	maxArchive    = 100 << 20
	maxUnpacked   = 1 << 30
	maxAnswer     = 64 << 20
)

// publishers is what was found out about the packages of a server.
type publishers struct {
	lines []string // to show
	known map[string][]string
}

type origin struct {
	record *provenance.Record // nil: there is none
	err    error              // it could not be checked
	bad    error              // it was checked, and is wrong
	note   string             // about its files
}

// lookUpPublishers checks the packages of a report. root is the one the server
// starts from, if its files are on this disk. before is what the last approval knew.
func (g *guard) lookUpPublishers(rep *sbom.Report, root string, before map[string][]string) *publishers {
	out := &publishers{known: map[string][]string{}}
	trust, err := sigstore()
	if err != nil {
		out.lines = append(out.lines, "publishers are not checked: "+err.Error())
		return out
	}
	ctx, cancel := context.WithTimeout(context.Background(), publisherTime)
	defer cancel()
	c := &checker{ctx: ctx, trust: trust}

	r := rep.Results[0]
	// Names of packages from a private index are nobody's business.
	private := slices.ContainsFunc(append(slices.Clone(r.Notes), r.Gaps...), func(s string) bool { return strings.Contains(s, " has pypi packages downloaded ") })
	var l []*sbom.Package
	var warn, notes []string
	elsewhere := 0
	for _, d := range r.Packages {
		p := rep.Packages[d]
		switch {
		case p.Local || p.Type != "npm" && p.Type != "pypi":
		case p.Type == "npm" && !strings.HasPrefix(p.Resolved, "https://registry.npmjs.org/"+p.Name+"/-/"), p.Type == "pypi" && (private || p.Resolved != ""):
			elsewhere++
			if key := p.Type + " " + p.Name; from(before[key]) != "" {
				warn = append(warn, fmt.Sprintf("WARNING: %s does not come from npm or PyPI any more, or that is not known. Before it was built from %s", p.Label(), from(before[key])))
				out.add(key, "")
			}
		default:
			l = append(l, p)
		}
	}
	found := make([]origin, len(l))
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(16, len(l)) {
		wg.Go(func() {
			for i := range next {
				if l[i].Type == "npm" {
					found[i] = c.npm(l[i], l[i].Dir == root)
				} else {
					found[i] = c.pypi(l[i], l[i].Dir == root)
				}
			}
		})
	}
	for i := range l {
		next <- i
	}
	close(next)
	wg.Wait()

	signed, none, failed := 0, 0, 0
	var why error
	for i, p := range l {
		o, key := found[i], p.Type+" "+p.Name
		old := before[key]
		was := from(old)
		if plain := strings.ReplaceAll(o.note, "WARNING: ", ""); plain != o.note {
			warn = append(warn, "WARNING: "+p.Label()+": "+plain)
		} else if plain != "" {
			notes = append(notes, p.Label()+": "+plain)
		}
		if errors.Is(o.bad, provenance.ErrUnknown) {
			o.err = o.bad
		}
		repo := ""
		switch {
		case o.err != nil:
			failed++
			why = o.err
			for _, s := range old { // to compare with the next time
				out.add(key, s)
			}
			// Without a network that is no news. Otherwise the package is odd.
			if was != "" && !errors.As(o.err, new(netError)) {
				warn = append(warn, fmt.Sprintf("WARNING: who published %s cannot be checked: %v. Before it was built from %s", p.Label(), o.err, was))
			}
			continue
		case o.bad != nil:
			warn = append(warn, fmt.Sprintf("WARNING: the signed record of %s is not valid: %v", p.Label(), o.bad))
		case o.record != nil:
			signed++
			repo = o.record.Source
			if p.Dir == root {
				notes = append([]string{strings.TrimSuffix(fmt.Sprintf("%s was built from %s (%s)", p.Label(), repo, o.record.Workflow), " ()")}, notes...)
			}
		default:
			none++
			if p.Dir == root {
				notes = append([]string{p.Label() + " has no signed record of where it was built"}, notes...)
			}
		}
		out.add(key, repo)
		switch {
		case old == nil || slices.Contains(old, repo):
		case repo == "" && o.bad == nil:
			warn = append(warn, fmt.Sprintf("WARNING: %s has no signed record of where it was built. The version you approved had one, from %s: its publisher changed how it is made, or somebody stole their account", p.Label(), was))
		case repo != "" && was != "":
			warn = append(warn, fmt.Sprintf("WARNING: %s comes from another repository: %s, before %s", p.Label(), repo, was))
		}
	}
	slices.Sort(warn)
	out.lines = append(warn, notes...)
	if n := signed + none + failed; n > 1 {
		out.lines = append(out.lines, fmt.Sprintf("of %d packages %d have a valid signed record of where they were built", n, signed))
	}
	if failed > 0 {
		out.lines = append(out.lines, fmt.Sprintf("the publishers of %d packages could not be checked: %v", failed, why))
	}
	if elsewhere > 0 {
		out.lines = append(out.lines, fmt.Sprintf("%d packages do not come from npm or PyPI, or that is not known, so their publishers are not checked", elsewhere))
	}
	return out
}

func (p *publishers) add(key, repo string) {
	if !slices.Contains(p.known[key], repo) {
		p.known[key] = append(p.known[key], repo)
		slices.Sort(p.known[key])
	}
}

// from leaves out versions without a record.
func from(l []string) string {
	return strings.Join(slices.DeleteFunc(slices.Clone(l), func(s string) bool { return s == "" }), " and ")
}

type checker struct {
	ctx   context.Context
	trust *provenance.Root
}

// fetch returns nil if there is no such thing.
func (c *checker) fetch(address, accept string, most int64) ([]byte, error) {
	r, err := request(c.ctx, address, accept)
	if errors.Is(err, errGone) {
		return nil, nil
	}
	if err != nil {
		return nil, netError{plainNet(err)}
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, most+1))
	if err != nil {
		return nil, netError{plainNet(err)}
	}
	if int64(len(b)) > most {
		return nil, fmt.Errorf("the answer is larger than %d MB", most>>20)
	}
	return b, nil
}

// netError is a failure that says nothing about the package.
type netError struct{ error }

// plainNet leaves the address out: it is long, and the same for every package.
func plainNet(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		return u.Err
	}
	return err
}

// ---- npm ----

func (c *checker) npm(p *sbom.Package, deep bool) (o origin) {
	// npm notes this sum for what it downloaded.
	sum := ""
	if s, ok := strings.CutPrefix(p.Integrity, "sha512-"); ok {
		if b, err := base64.StdEncoding.DecodeString(s); err == nil {
			sum = hex.EncodeToString(b)
		}
	}
	if deep {
		b, err := c.fetch(npmRegistry+p.Name+"/-/"+path.Base(p.Name)+"-"+p.Version+".tgz", "", maxArchive)
		if err == nil && b == nil {
			err = errors.New("npm does not have this version any more")
		}
		if err != nil {
			return origin{err: err}
		}
		s := sha512.Sum512(b)
		sum = hex.EncodeToString(s[:])
		o.note = sameFiles(p.Dir, func(f func(string, io.Reader) error) error { return untar(b, f) })
		if n := onlyHere(p.Dir, b); n > 0 {
			o.note += fmt.Sprintf("; %d more files are here that it does not have", n)
		}
	}
	b, err := c.fetch(npmRegistry+"-/npm/v1/attestations/"+url.PathEscape(p.Name)+"@"+url.PathEscape(p.Version), "", maxAnswer)
	if err != nil {
		o.err = err
		return o
	}
	if b != nil {
		o.record, o.bad = c.trust.NPM(b)
	}
	if o.record != nil {
		name := "pkg:npm/" + strings.Replace(p.Name, "@", "%40", 1) + "@" + p.Version
		switch {
		case sum == "":
			o.record, o.err = nil, errors.New("npm noted no SHA-512 when it installed them")
		case !o.record.Has(name, "sha512", sum):
			o.record, o.bad = nil, errors.New("it is about other files than those installed")
		}
	}
	if deep && o.record == nil && o.bad == nil && o.err == nil {
		o.note += c.npmEarlier(p)
	}
	return o
}

// untar gives every file of a package of npm to f. Its top folder can have any name.
func untar(b []byte, f func(string, io.Reader) error) error {
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return err
	}
	t := tar.NewReader(io.LimitReader(z, maxUnpacked))
	for {
		h, err := t.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if _, rel, ok := strings.Cut(strings.TrimPrefix(h.Name, "./"), "/"); ok && h.Typeflag == tar.TypeReg {
			if err := f(path.Clean(rel), t); err != nil {
				return err
			}
		}
	}
}

// onlyHere counts files of an installed package that its archive does not have.
func onlyHere(dir string, b []byte) int {
	has := map[string]bool{".npmignore": true}
	untar(b, func(p string, _ io.Reader) error { has[p] = true; return nil })
	n := 0
	fs.WalkDir(os.DirFS(dir), ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return nil
		case d.IsDir() && d.Name() == "node_modules":
			return fs.SkipDir
		case !d.IsDir() && !has[p]:
			n++
		}
		return nil
	})
	return n
}

// sameFiles compares an archive with the files below dir.
func sameFiles(dir string, each func(func(string, io.Reader) error) error) string {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "WARNING: its files cannot be compared with the published ones"
	}
	defer root.Close()
	n := 0
	var differ []string
	err = each(func(p string, r io.Reader) error {
		if path.Base(p) == ".gitignore" { // npm renames it
			return nil
		}
		n++
		want, err := hashOf(r)
		if err != nil {
			return err
		}
		h := ""
		if f, err := openIn(root, p); err == nil {
			h, _ = hashOf(f)
			f.Close()
		}
		if h != want {
			differ = append(differ, p)
		}
		return nil
	})
	switch {
	case err != nil:
		return "WARNING: the published archive is damaged, so its files are not compared"
	case len(differ) > 0:
		return fmt.Sprintf("WARNING: %d of its %d files are not as published, such as %s", len(differ), n, differ[0])
	}
	return fmt.Sprintf("its %d files are exactly as published", n)
}

var numbersRE = regexp.MustCompile(`^\d+(?:\.\d+)*$`)

// npmEarlier needs the long description of a package: only that has the times.
func (c *checker) npmEarlier(p *sbom.Package) string {
	b, err := c.fetch(npmRegistry+strings.Replace(p.Name, "/", "%2f", 1), "", maxAnswer)
	var m struct {
		Versions map[string]struct {
			Dist struct{ Attestations json.RawMessage }
		}
		Time map[string]any // of a deleted package it holds more than times
	}
	if err != nil || json.Unmarshal(b, &m) != nil {
		return "; whether earlier versions had a signed record could not be checked"
	}
	at := func(v string) time.Time {
		s, _ := m.Time[v].(string)
		t, _ := time.Parse(time.RFC3339, s)
		return t
	}
	signed := map[string]time.Time{}
	for v, x := range m.Versions {
		if len(x.Dist.Attestations) > 0 {
			signed[v] = at(v)
		}
	}
	return earlier(at(p.Version), signed)
}

// earlier says so if versions published before this one had a record. Those that
// are not plain numbers, such as 2.0.0-beta, are left out: often a build service
// publishes them, and a person the others.
func earlier(at time.Time, signed map[string]time.Time) string {
	last := ""
	for v, t := range signed {
		if numbersRE.MatchString(v) && !t.IsZero() && t.Before(at) && (last == "" || t.After(signed[last])) {
			last = v
		}
	}
	if last == "" {
		return ""
	}
	return fmt.Sprintf("; WARNING: version %s, published before it, had a signed record. This one has none: its publisher changed how it is made, or somebody stole their account", last)
}

// ---- PyPI ----

var pyNameRE = regexp.MustCompile(`[-_.]+`)

func pyName(s string) string { return strings.ToLower(pyNameRE.ReplaceAllString(s, "-")) }

type pypiFile struct {
	Filename, URL string
	Provenance    string
	Hashes        struct{ Sha256 string }
	Uploaded      time.Time `json:"upload-time"`
}

func (c *checker) pypi(p *sbom.Package, deep bool) (o origin) {
	b, err := c.fetch(pypiIndex+"simple/"+url.PathEscape(pyName(p.Name))+"/", "application/vnd.pypi.simple.v1+json", maxAnswer)
	if err != nil {
		return origin{err: err}
	}
	var m struct{ Files []pypiFile }
	if b == nil || json.Unmarshal(b, &m) != nil {
		return origin{err: errors.New("PyPI does not know it")}
	}
	tags := wheelTags(p.Dir)
	var file *pypiFile
	signed := map[string]time.Time{}
	for i, f := range m.Files {
		parts := strings.Split(strings.TrimSuffix(f.Filename, ".whl"), "-")
		if !strings.HasSuffix(f.Filename, ".whl") || len(parts) < 5 {
			continue
		}
		if f.Provenance != "" {
			signed[parts[1]] = f.Uploaded
		}
		if parts[1] == p.Version && slices.Equal(tags, expandTags(parts[len(parts)-3:])) {
			file = &m.Files[i]
		}
	}
	if file == nil {
		return origin{err: errors.New("PyPI has no archive that fits, so it was built on this computer or is gone")}
	}
	sum := file.Hashes.Sha256
	if deep {
		if !strings.HasPrefix(file.URL, pypiFiles) {
			return origin{err: errors.New("PyPI names an unexpected address")}
		}
		b, err := c.fetch(file.URL, "", maxArchive)
		if err != nil || b == nil {
			return origin{err: cmp.Or(err, errors.New("the archive is gone"))}
		}
		s := sha256.Sum256(b)
		sum = hex.EncodeToString(s[:])
		o.note = sameFiles(filepath.Dir(p.Dir), func(f func(string, io.Reader) error) error { return unzip(b, f) })
	}
	if file.Provenance == "" {
		if deep {
			o.note += earlier(file.Uploaded, signed)
		}
		return o
	}
	if !strings.HasPrefix(file.Provenance, pypiIndex) {
		return origin{note: o.note, err: errors.New("PyPI names an unexpected address")}
	}
	if b, err = c.fetch(file.Provenance, "", maxAnswer); err != nil {
		o.err = err
		return o
	}
	if b == nil {
		o.bad = errors.New("PyPI names one, but does not have it")
		return o
	}
	if o.record, o.bad = c.trust.PyPI(b); o.record != nil && !o.record.Has(file.Filename, "sha256", sum) {
		o.record, o.bad = nil, errors.New("it is about another file")
	}
	return o
}

// unzip leaves out what an installer changes or puts elsewhere.
func unzip(b []byte, f func(string, io.Reader) error) error {
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return err
	}
	left := int64(maxUnpacked)
	for _, x := range z.File {
		top, rel, _ := strings.Cut(x.Name, "/")
		if x.Mode().IsDir() || strings.HasSuffix(top, ".data") || strings.HasSuffix(top, ".dist-info") && rel == "RECORD" {
			continue
		}
		if left -= int64(x.UncompressedSize64); left < 0 {
			return errors.New("too large")
		}
		r, err := x.Open()
		if err != nil {
			return err
		}
		err = f(path.Clean(x.Name), r)
		r.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// wheelTags reads which kind of archive a Python package was installed from.
func wheelTags(dir string) []string {
	f, err := os.Open(filepath.Join(dir, "WHEEL"))
	if err != nil {
		return nil
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 1<<16))
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if t, ok := strings.CutPrefix(l, "Tag:"); ok {
			out = append(out, strings.TrimSpace(t))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// expandTags does the same for a file name, in which "py2.py3" means both.
func expandTags(l []string) []string {
	var out []string
	for _, a := range strings.Split(l[0], ".") {
		for _, b := range strings.Split(l[1], ".") {
			for _, c := range strings.Split(l[2], ".") {
				out = append(out, a+"-"+b+"-"+c)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
