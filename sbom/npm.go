package sbom

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Limits on untrusted input. Reaching one is reported as a gap.
const (
	maxManifest = 4 << 20
	maxLockfile = 64 << 20
	maxPkgFiles = 100_000
	maxPkgBytes = 1 << 30
)

// packageNameRE keeps a name from escaping node_modules ("../../etc").
var packageNameRE = regexp.MustCompile(`^(@[A-Za-z0-9_~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9_~-][A-Za-z0-9._~-]*$`)

// object decodes a JSON object. Decoding into a struct would also accept
// "Version" for "version", which npm does not, so a package could show us
// something else than npm sees.
func object(b []byte) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	json.Unmarshal(b, &m)
	return m
}

func text(b json.RawMessage) string {
	var s string
	json.Unmarshal(b, &s)
	return s
}

func (s *scanner) manifest(dir string) (map[string]json.RawMessage, error) {
	b, err := readFile(s.fs, path.Join(dir, "package.json"), maxManifest)
	if err != nil {
		return nil, err
	}
	m := object(bytes.TrimPrefix(b, []byte("\ufeff")))
	if m == nil {
		return nil, errors.New("not valid JSON")
	}
	return m, nil
}

func (s *scanner) isDir(p string) bool {
	st, err := s.fs.Stat(p)
	return err == nil && st.IsDir()
}

// load reads the package in dir (a real path). It never fails: what cannot
// be read becomes a gap.
func (s *scanner) load(dir string) *Package {
	if p := s.pkgs[dir]; p != nil {
		return p
	}
	if isDist(dir) {
		return s.loadDist(dir)
	}
	p := &Package{Type: "npm", fs: s.fs, codeDir: dir, Dir: dir, Local: !strings.Contains(dir, "/node_modules/")}
	s.pkgs[dir] = p
	gap := func(f string, a ...any) { p.Gaps = append(p.Gaps, fmt.Sprintf(f, a...)) }

	folder := path.Base(dir)
	if up := path.Base(path.Dir(dir)); strings.HasPrefix(up, "@") {
		folder = up + "/" + folder
	}
	m, err := s.manifest(dir)
	if err != nil {
		gap("package.json cannot be read, so its version and dependencies are unknown")
	}
	p.Name, p.Version = text(m["name"]), text(m["version"])
	if p.Name == "" {
		p.Name = folder
	}

	optional := object(m["optionalDependencies"])
	peers := object(m["peerDependenciesMeta"])
	deps := map[string]bool{} // name -> required
	for _, k := range []string{"dependencies", "peerDependencies", "optionalDependencies"} {
		for name := range object(m[k]) {
			_, opt := optional[name]
			opt = opt || (k == "peerDependencies" && string(object(peers[name])["optional"]) == "true")
			deps[name] = deps[name] || !opt
		}
	}
	names := make([]string, 0, len(deps))
	for name := range deps {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if d := s.resolve(dir, name); d != "" {
			p.Deps = append(p.Deps, d)
		} else if deps[name] {
			gap("dependency %s is declared but not installed", name)
		}
	}
	if !p.Local {
		// A local project's node_modules also holds its development tools, so
		// only installed packages are checked for undeclared contents.
		var gaps []string
		p.extras, gaps = s.children(dir)
		p.Gaps = append(p.Gaps, gaps...)
	}

	scripts := object(m["scripts"])
	for _, k := range []string{"preinstall", "install", "postinstall"} {
		if text(scripts[k]) != "" {
			p.InstallScripts = append(p.InstallScripts, k)
		}
	}
	if text(scripts["install"]) == "" && text(scripts["preinstall"]) == "" && string(m["gypfile"]) != "false" {
		if _, err := s.fs.Lstat(path.Join(dir, "binding.gyp")); err == nil {
			p.InstallScripts = append(p.InstallScripts, "node-gyp") // npm builds these on its own
		}
	}

	if p.Fingerprint, err = s.fingerprint(dir, skipPackage(p.Local)); err != nil {
		gap("files could not be fingerprinted: %v", err)
	}

	if !p.Local {
		s.applyLock(p, folder, gap)
	}
	return p
}

// resolve finds a dependency the way Node.js does: in node_modules of the
// package, then of each parent folder.
func (s *scanner) resolve(from, name string) string {
	if !packageNameRE.MatchString(name) {
		return ""
	}
	for d := from; ; d = path.Dir(d) {
		if path.Base(d) != "node_modules" {
			if c := path.Join(d, "node_modules", name); s.isDir(c) {
				if r, err := s.fs.EvalSymlinks(c); err == nil {
					return r
				}
			}
		}
		if d == path.Dir(d) {
			return ""
		}
	}
}

// sumOf is the hash of files no package fingerprint covers, for display. It
// makes an edit show up when two scans are compared.
func (s *scanner) sumOf(files ...string) string {
	h := sha256.New()
	for _, f := range files {
		sum, _, err := s.hashFile(f, maxPkgBytes)
		if err != nil {
			sum = []byte("unreadable")
		}
		line(h, "file", f[strings.LastIndex(f, "/")+1:], hex.EncodeToString(sum))
	}
	return " (SHA-256 " + hex.EncodeToString(h.Sum(nil)) + ")"
}

// children lists the packages in dir/node_modules.
func (s *scanner) children(dir string) (dirs, gaps []string) {
	nm := path.Join(dir, "node_modules")
	var walk func(d string, scope bool)
	walk = func(d string, scope bool) {
		ents, err := s.fs.ReadDir(d)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				gaps = append(gaps, "a node_modules folder cannot be read")
			}
			return
		}
		for _, e := range ents {
			c := path.Join(d, e.Name())
			switch {
			case strings.HasPrefix(e.Name(), "."): // .bin, .package-lock.json, .cache
			case !s.isDir(c):
				gaps = append(gaps, "node_modules contains a loose file: "+e.Name()+s.sumOf(c))
			case strings.HasPrefix(e.Name(), "@") && !scope:
				walk(c, true)
			default:
				if r, err := s.fs.EvalSymlinks(c); err == nil {
					dirs = append(dirs, r)
				}
			}
		}
	}
	walk(nm, false)
	return dirs, gaps
}

// fingerprint hashes the name and content of every file of a package, except
// what skip leaves out, such as node_modules: those packages have their own.
func (s *scanner) fingerprint(dir string, skip func(rel string) bool) (string, error) {
	h := sha256.New()
	files, size := 0, int64(0)
	var walk func(rel string) error
	walk = func(rel string) error {
		ents, err := s.fs.ReadDir(path.Join(dir, rel))
		if err != nil {
			return plain(err)
		}
		sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
		for _, e := range ents {
			r := path.Join(rel, e.Name())
			if skip(r) {
				continue
			}
			if files++; files > maxPkgFiles {
				return fmt.Errorf("more than %d files", maxPkgFiles)
			}
			switch p := path.Join(dir, r); {
			case e.IsDir():
				if err := walk(r); err != nil {
					return err
				}
			case e.Type().IsRegular():
				sum, n, err := s.hashFile(p, maxPkgBytes-size)
				if err != nil {
					return plain(err)
				}
				size += n
				line(h, "file", r, hex.EncodeToString(sum))
			case e.Type()&fs.ModeSymlink != 0:
				target, err := s.fs.EvalSymlinks(p)
				if err != nil {
					target = "broken"
				} else if t, ok := strings.CutPrefix(target, dir+"/"); ok {
					target = t
				}
				line(h, "link", r, target)
			default:
				line(h, "special", r, e.Type().String())
			}
		}
		return nil
	}
	if err := walk(""); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// skipPackage leaves out other packages and, in the user's own projects, what
// changes all the time.
func skipPackage(local bool) func(string) bool {
	return func(r string) bool {
		return r == "node_modules" || local && (r == ".git" || r == ".venv" || r == "venv" || path.Base(r) == "__pycache__")
	}
}

// line is unambiguous even for file names that contain spaces or newlines.
func line(h hash.Hash, kind, name, value string) { fmt.Fprintf(h, "%s %q %q\n", kind, name, value) }

// hashFile returns the SHA-256 and size of a file. A container image knows
// them already.
func (s *scanner) hashFile(p string, max int64) ([]byte, int64, error) {
	if x, ok := s.fs.(interface {
		Sum256(string) ([]byte, int64, error)
	}); ok {
		return x.Sum256(p)
	}
	rc, err := s.fs.Open(p)
	if err != nil {
		return nil, 0, err
	}
	defer rc.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(rc, max+1))
	if err == nil && n > max {
		err = fmt.Errorf("more than %d bytes", maxPkgBytes)
	}
	return h.Sum(nil), n, err
}

// plain drops the path from a file error: paths hold the user's name.
func plain(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// ---- lockfile ----

type lockfile struct {
	packages map[string]json.RawMessage
	err      error
}

func (s *scanner) lock(p string) *lockfile {
	if l := s.locks[p]; l != nil {
		return l
	}
	l := &lockfile{}
	s.locks[p] = l
	b, err := readFile(s.fs, p, maxLockfile)
	if errors.Is(err, fs.ErrNotExist) {
		return l
	}
	if err == nil {
		if l.packages = object(object(b)["packages"]); l.packages == nil {
			err = errors.New("no package list (not JSON, or older than npm 7)")
		}
	}
	l.err = err
	return l
}

// applyLock adds what the lockfile records about p. The outermost lockfile
// that knows the package wins, because an inner one ships inside a package
// and its author controls it.
func (s *scanner) applyLock(p *Package, folder string, gap func(string, ...any)) {
	const nm = "/node_modules/"
	found, name := false, folder
	defer func() {
		// Trust where npm put it, not what the package says about itself.
		if p.Name != name {
			gap("installed as %s but calls itself %s", name, p.Name)
			p.Name = name
		}
	}()
	for i := 0; ; {
		j := strings.Index(p.Dir[i:], nm)
		if j < 0 {
			break
		}
		root, key := p.Dir[:i+j], p.Dir[i+j+1:]
		i += j + len(nm) - 1
		// npm keeps the first one next to what it installed; the second can
		// be newer than the installed files.
		for _, f := range []string{"node_modules/.package-lock.json", "package-lock.json"} {
			l := s.lock(path.Join(root, f))
			if l.err != nil {
				p.lockErr = "a lockfile cannot be used: " + plain(l.err).Error()
			}
			if l.packages == nil {
				continue
			}
			found = true
			e := object(l.packages[key])
			if e == nil {
				continue
			}
			if v := text(e["version"]); v != "" && v != p.Version {
				gap("the lockfile says version %s, but the installed files say %s", v, p.Version)
				return // the hash belongs to another version
			}
			if n := text(e["name"]); packageNameRE.MatchString(n) {
				name = n // installed under another name
			}
			p.Integrity = strongest(text(e["integrity"]))
			p.Resolved = publicURL(text(e["resolved"]))
			return
		}
	}
	if found {
		gap("installed but missing from the lockfile")
	}
}

// strongest picks the best hash of an integrity value, or "" if none is valid.
func strongest(integrity string) string {
	for _, alg := range []struct {
		name string
		size int
	}{{"sha512", 64}, {"sha384", 48}, {"sha256", 32}, {"sha1", 20}} {
		for _, f := range strings.Fields(integrity) {
			v, ok := strings.CutPrefix(f, alg.name+"-")
			v, _, _ = strings.Cut(v, "?")
			if b, err := base64.StdEncoding.DecodeString(v); ok && err == nil && len(b) == alg.size {
				return alg.name + "-" + v
			}
		}
	}
	return ""
}

// publicURL removes everything from a download URL that can hold a token.
func publicURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	switch u.Scheme {
	case "http", "https", "git", "ssh", "git+ssh", "git+https", "git+http":
		return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
	}
	return ""
}
