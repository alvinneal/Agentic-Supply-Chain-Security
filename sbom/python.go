package sbom

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
)

// pyEnv is a set of folders one Python program imports packages from.
type pyEnv struct {
	prefix string // of a virtual environment
	venv   bool   // made for one program or project, not shared
	sites  []string
	dists  map[string]string // normalized name -> .dist-info folder
	files  map[string]string // file -> .dist-info folder, from every RECORD
	gaps   []string
	notes  []string

	checked bool // checkLoose is done
}

var (
	pythonRE   = regexp.MustCompile(`^python([0-9](\.[0-9]+)?)?$`)
	pyVersionR = regexp.MustCompile(`^python([0-9]\.[0-9]+)$`)
	pyNameRE   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	pyReqRE    = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)`)
	pySepRE    = regexp.MustCompile(`[-_.]+`)
	commitRE   = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
	pyLibRE    = regexp.MustCompile(`^python3(\.[0-9]+)?$`)
	projectRE  = regexp.MustCompile(`(?ms)^\[project\]\s*$(.*?)(^\[|\z)`)
	projNameRE = regexp.MustCompile(`(?m)^name\s*=\s*["']([^"']+)["']`)
)

// pyCode are the files Python can load.
var pyCode = set(".py .pyc .so .pyd .pth .zip .egg")

func normPy(s string) string { return pySepRE.ReplaceAllString(strings.ToLower(s), "-") }

func isDist(dir string) bool {
	return strings.HasSuffix(dir, ".dist-info") || strings.HasSuffix(dir, ".egg-info")
}

// venvAt returns the virtual environment in prefix, or nil.
func (s *scanner) venvAt(prefix string) *pyEnv {
	cfg, err := readFile(s.fs, path.Join(prefix, "pyvenv.cfg"), 1<<16)
	if err != nil {
		return nil
	}
	var sites []string
	ents, _ := s.fs.ReadDir(path.Join(prefix, "lib"))
	for _, e := range ents {
		if pyLibRE.MatchString(e.Name()) {
			sites = append(sites, path.Join(prefix, "lib", e.Name(), "site-packages"))
		}
	}
	env := s.pyEnv(true, sites)
	env.prefix = prefix
	if regexp.MustCompile(`(?mi)^include-system-site-packages\s*=\s*true`).Match(cfg) && len(env.gaps) == 0 {
		env.gaps = append(env.gaps, "it can also load the system's Python packages, which are not listed")
	}
	return env
}

// venvOf returns the virtual environment whose bin folder holds program p.
// p is not resolved first: python itself is a link that leads out of it.
func (s *scanner) venvOf(p string) *pyEnv {
	if e := s.venvAt(path.Join(path.Dir(p), "..")); e != nil {
		return e
	}
	if r, err := s.fs.EvalSymlinks(p); err == nil {
		return s.venvAt(path.Join(path.Dir(r), ".."))
	}
	return nil
}

// interpreter returns the packages a Python program can import.
func (s *scanner) interpreter(p string) *pyEnv {
	if e := s.venvOf(p); e != nil {
		return e
	}
	real, err := s.fs.EvalSymlinks(p)
	if err != nil {
		return s.pyEnv(false, nil)
	}
	var sites []string
	add := func(prefix string) {
		ents, _ := s.fs.ReadDir(path.Join(prefix, "lib"))
		m := pyVersionR.FindStringSubmatch(path.Base(real))
		for _, e := range ents {
			// "python3" is Debian's folder for every 3.x version
			if pyLibRE.MatchString(e.Name()) && (m == nil || e.Name() == "python3" || e.Name() == "python"+m[1]) {
				sites = append(sites, path.Join(prefix, "lib", e.Name(), "site-packages"), path.Join(prefix, "lib", e.Name(), "dist-packages"))
			}
		}
		if m != nil {
			sites = append(sites, path.Join(prefix, "Library/Python", m[1], "lib/python/site-packages")) // macOS, per user
		}
	}
	add(path.Join(s.env.Home, ".local"))
	add(s.env.Home)
	add("/usr/local")
	add(path.Join(path.Dir(p), ".."))
	add(path.Join(path.Dir(real), ".."))
	_, image := s.fs.(*Image) // an image belongs to one server
	return s.pyEnv(image, sites)
}

// pyEnv lists the packages in sites. Like in Python, the first one wins.
func (s *scanner) pyEnv(venv bool, sites []string) *pyEnv {
	key := fmt.Sprintf("%t %q", venv, sites)
	if e := s.envs[key]; e != nil {
		return e
	}
	e := &pyEnv{venv: venv, dists: map[string]string{}, files: map[string]string{}}
	s.envs[key] = e
	seen := map[string]bool{}
	for _, site := range sites {
		site, err := s.fs.EvalSymlinks(site)
		if err != nil || seen[site] {
			continue
		}
		seen[site] = true
		ents, err := s.fs.ReadDir(site)
		if err != nil {
			e.gaps = append(e.gaps, "a Python package folder cannot be read")
			continue
		}
		e.sites = append(e.sites, site)
		for _, d := range ents {
			if !isDist(d.Name()) {
				continue
			}
			dir := path.Join(site, d.Name())
			name, _, _ := strings.Cut(d.Name(), "-")
			if n := normPy(strings.TrimSuffix(name, ".egg-info")); e.dists[n] == "" {
				e.dists[n] = dir
				if s.envOf[dir] == nil {
					s.envOf[dir] = e
				}
			}
			for _, f := range s.record(dir) {
				if f.path != "" {
					e.files[f.path] = dir
				}
			}
		}
	}
	return e
}

func (e *pyEnv) all() []string {
	var out []string
	for _, d := range e.dists {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

type pyFile struct{ rel, path, sum string } // path is "" when it points outside

// record reads the list of files an installer wrote for a package.
func (s *scanner) record(dist string) []pyFile {
	if r, ok := s.records[dist]; ok {
		return r
	}
	var out []pyFile
	b, err := readFile(s.fs, path.Join(dist, "RECORD"), maxLockfile)
	if err == nil {
		site := path.Dir(dist)
		prefix := path.Join(site, "../../..") // <prefix>/lib/python3.x/site-packages
		r := csv.NewReader(bytes.NewReader(b))
		r.FieldsPerRecord, r.LazyQuotes = -1, true
		rows, _ := r.ReadAll()
		for _, row := range rows {
			f := pyFile{rel: row[0]}
			// The list is untrusted: never follow it out of the installation.
			if p := path.Join(site, row[0]); !path.IsAbs(row[0]) && inside(p, prefix) {
				f.path = p
			}
			if len(row) > 1 {
				f.sum = row[1]
			}
			out = append(out, f)
		}
	}
	s.records[dist] = out
	return out
}

func inside(p, dir string) bool { return strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/") }

// headers reads the top of a METADATA file.
func headers(b []byte) map[string][]string {
	out := map[string][]string{}
	for l := range strings.Lines(string(b)) {
		l = strings.TrimRight(l, "\r\n")
		if l == "" {
			break
		}
		if k, v, ok := strings.Cut(l, ":"); ok && !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "\t") {
			k = strings.ToLower(k)
			out[k] = append(out[k], strings.TrimSpace(v))
		}
	}
	return out
}

// loadDist reads an installed Python package.
func (s *scanner) loadDist(dir string) *Package {
	p := &Package{Type: "pypi", fs: s.fs, Dir: dir}
	s.pkgs[dir] = p
	gap := func(f string, a ...any) { p.Gaps = append(p.Gaps, fmt.Sprintf(f, a...)) }
	env := s.envOf[dir]

	base := strings.TrimSuffix(strings.TrimSuffix(path.Base(dir), ".dist-info"), ".egg-info")
	name, version, _ := strings.Cut(base, "-")
	p.Name, p.Version = normPy(name), version
	var meta []byte
	var err error
	for _, f := range []string{"METADATA", "PKG-INFO", ""} { // "": .egg-info can be a file
		if meta, err = readFile(s.fs, path.Join(dir, f), maxManifest); err == nil {
			break
		}
	}
	h := headers(meta)
	if err != nil {
		gap("its metadata cannot be read, so its dependencies are unknown")
	} else {
		if n := h["name"]; len(n) > 0 && normPy(n[0]) != p.Name {
			gap("installed as %s but calls itself %s", p.Name, n[0])
		}
		if v := h["version"]; len(v) > 0 {
			p.Version = v[0]
		}
		if strings.HasSuffix(dir, ".egg-info") && len(h["requires-dist"]) == 0 {
			gap("old package format: its dependencies are unknown")
		}
	}
	missing := map[string]bool{}
	deps := map[string]bool{}
	for _, r := range h["requires-dist"] {
		m := pyReqRE.FindStringSubmatch(r)
		if m == nil {
			continue
		}
		if d := env.dists[normPy(m[1])]; d != "" {
			// ponytail: an optional dependency that is installed counts as
			// one, whether or not that option was asked for: Python uses it.
			deps[d] = true
		} else if !strings.Contains(r, ";") { // the rest applies to some systems or options only
			missing[m[1]] = true
		}
	}
	p.Deps = keys(deps)
	for _, n := range keys(missing) {
		gap("dependency %s is declared but not installed", n)
	}

	editable := s.directURL(p, gap)
	files := s.record(dir)
	for _, f := range files {
		if f.path != "" && !strings.HasSuffix(f.path, ".pyc") {
			p.code = append(p.code, f.path)
		}
	}
	switch {
	case editable != "":
		p.code, p.codeDir = nil, editable
		if sum, err := s.fingerprint(editable, skipPackage(true)); err != nil {
			gap("files could not be fingerprinted: %v", err)
		} else {
			p.Fingerprint = sum
		}
	case len(files) == 0:
		gap("it has no list of its files, so they cannot be checked or fingerprinted")
	default:
		s.verify(p, files, gap)
	}
	return p
}

// directURL reads where a package that is not from a package index came
// from. It returns the source folder of an editable install.
func (s *scanner) directURL(p *Package, gap func(string, ...any)) string {
	b, err := readFile(s.fs, path.Join(p.Dir, "direct_url.json"), maxManifest)
	if err != nil {
		return ""
	}
	m := object(b)
	u := text(m["url"])
	folder, isFile := strings.CutPrefix(u, "file://")
	p.Local = isFile
	if vcs := text(object(m["vcs_info"])["vcs"]); vcs == "git" && !strings.HasPrefix(u, "git") {
		u = "git+" + u
	}
	if p.Resolved = publicURL(u); p.Resolved != "" {
		if c := text(object(m["vcs_info"])["commit_id"]); commitRE.MatchString(c) {
			p.Resolved += "@" + c
		}
	}
	if h := text(object(object(m["archive_info"])["hashes"])["sha256"]); h != "" {
		if sum, err := hex.DecodeString(h); err == nil {
			p.Integrity = strongest("sha256-" + base64.StdEncoding.EncodeToString(sum))
		}
	}
	if string(object(m["dir_info"])["editable"]) != "true" || !isFile {
		return ""
	}
	if folder, err = s.fs.EvalSymlinks(folder); err != nil || s.aboveHome(folder) {
		gap("its source folder cannot be examined")
		return ""
	}
	return folder
}

// verify compares the files on disk with the hashes noted at install time,
// and fingerprints them.
func (s *scanner) verify(p *Package, files []pyFile, gap func(string, ...any)) {
	site := path.Dir(p.Dir)
	prefix := path.Join(site, "../../..")
	files = append([]pyFile{}, files...)
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })
	h := sha256.New()
	var changed, gone []string
	outside, size := 0, int64(0)
	if len(files) > maxPkgFiles {
		gap("files could not be fingerprinted: more than %d files", maxPkgFiles)
		return
	}
	for _, f := range files {
		if f.path == "" {
			outside++
			continue
		}
		if strings.Contains(f.path, "/__pycache__/") {
			continue // Python rewrites these itself
		}
		sum, n, err := s.hashFile(f.path, maxPkgBytes-size)
		size += n
		if err != nil {
			gone = append(gone, f.rel)
			continue
		}
		if want, ok := strings.CutPrefix(f.sum, "sha256="); ok && want != base64.RawURLEncoding.EncodeToString(sum) {
			changed = append(changed, f.rel)
		}
		if path.Dir(f.path) == p.Dir {
			switch path.Base(f.path) {
			case "RECORD", "INSTALLER", "REQUESTED", "direct_url.json", "uv_cache.json":
				continue // about this installation, not part of the package
			}
		}
		if !inside(f.path, site) {
			// Start scripts hold the path of the environment, which differs
			// each time uvx makes one. That alone is not a change.
			if b, err := readFile(s.fs, f.path, 1<<16); err == nil {
				t := sha256.Sum256(bytes.ReplaceAll(b, []byte(prefix), []byte("{env}")))
				sum = t[:]
			}
		}
		line(h, "file", f.rel, hex.EncodeToString(sum))
		if path.Dir(f.path) == site && strings.HasSuffix(f.path, ".pth") {
			if b, err := readFile(s.fs, f.path, 1<<20); err != nil || runsCode(b) {
				p.StartupFiles = append(p.StartupFiles, path.Base(f.path))
			}
		}
	}
	p.Fingerprint = hex.EncodeToString(h.Sum(nil))
	if len(changed) > 0 {
		gap("%d files were changed after the install: %s", len(changed), some(changed))
	}
	if len(gone) > 0 {
		gap("%d of its files are missing or cannot be read: %s", len(gone), some(gone))
	}
	if outside > 0 {
		gap("it lists %d files outside its installation", outside)
	}
}

// runsCode reports whether a .pth file runs code at every Python start.
func runsCode(b []byte) bool {
	for l := range strings.Lines(string(b)) {
		if strings.HasPrefix(l, "import ") || strings.HasPrefix(l, "import\t") {
			return true
		}
	}
	return false
}

func some(list []string) string {
	if len(list) > 3 {
		return strings.Join(list[:3], ", ") + ", ..."
	}
	return strings.Join(list, ", ")
}

// checkLoose looks for files that belong to no package. Python loads them all
// the same, and a .pth or sitecustomize.py among them runs at every start.
func (s *scanner) checkLoose(e *pyEnv) {
	if e.checked || len(e.dists) == 0 {
		return
	}
	e.checked = true
	for _, d := range e.dists {
		if len(s.record(d)) == 0 {
			return // that package's files are unknown; it has a gap of its own
		}
	}
	var loose, paths []string
	n := 0
	for _, site := range e.sites {
		var walk func(rel string)
		walk = func(rel string) {
			ents, err := s.fs.ReadDir(path.Join(site, rel))
			if err != nil {
				loose = append(loose, rel+"/ (cannot be read)")
				return
			}
			for _, f := range ents {
				r := path.Join(rel, f.Name())
				p := path.Join(site, r)
				if n++; n > maxPkgFiles {
					return
				}
				switch {
				case f.Name() == "__pycache__" || (rel == "" && isDist(f.Name())):
				case f.IsDir():
					walk(r)
				case e.files[p] != "":
				case r == "_virtualenv.py" || r == "_virtualenv.pth" && s.is(p, "import _virtualenv"):
					// every environment made by uv or virtualenv has these
					if sum, _, err := s.hashFile(p, maxManifest); err == nil && r == "_virtualenv.py" {
						e.notes = append(e.notes, "the environment has a start-up file from uv or virtualenv: _virtualenv.py, SHA-256 "+hex.EncodeToString(sum))
					}
				case pyCode[path.Ext(r)]:
					loose, paths = append(loose, r), append(paths, p)
				}
			}
		}
		walk("")
	}
	if n > maxPkgFiles {
		e.gaps = append(e.gaps, "the Python environment is too large to look for loose files")
	}
	if len(loose) > 0 {
		e.gaps = append(e.gaps, fmt.Sprintf("%d files in the Python environment belong to no package: %s%s", len(loose), some(loose), s.sumOf(paths...)))
	}
}

func (s *scanner) is(p, content string) bool {
	b, err := readFile(s.fs, p, 1<<12)
	return err == nil && strings.TrimSpace(string(b)) == content
}

// ---- tracing ----

// Options whose value is the next argument.
var (
	uvValue = set("--from --with -w --with-editable --with-requirements --python -p --index --default-index --index-url -i --extra-index-url --find-links -f --constraints -c --overrides --build-constraints -b --exclude-newer --index-strategy --keyring-provider --resolution --prerelease --link-mode --cache-dir --env-file --color --directory --project --config-file --refresh-package --upgrade-package -P --reinstall-package --no-build-package --no-binary-package --config-setting -C --torch-backend --allow-insecure-host --extra --group --no-group --only-group --package --python-platform --no-extra --fork-strategy")
	pyValue = set("-W -X --check-hash-based-pycs")
	pipxVal = set("--spec --python --pip-args --index-url -i --with --suffix")
)

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(s) {
		m[f] = true
	}
	return m
}

// options splits "--flag value" arguments from the command that follows.
func options(args []string, takesValue map[string]bool) (map[string][]string, []string) {
	out := map[string][]string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		flag, val, hasVal := strings.Cut(a, "=")
		switch {
		case a == "--":
			return out, args[i+1:]
		case !strings.HasPrefix(a, "-"):
			return out, args[i:]
		case !hasVal && takesValue[a] && i+1 < len(args):
			i++
			val = args[i]
		}
		out[flag] = append(out[flag], val)
	}
	return out, nil
}

func last(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[len(v)-1]
}

func at(cwd, p string) string {
	if p == "" || path.IsAbs(p) {
		return p
	}
	if cwd == "" {
		return ""
	}
	return path.Join(cwd, p)
}

// python handles "python script.py" and "python -m module".
func (s *scanner) python(env *pyEnv, args []string, cwd string) (target, error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-m" || (len(a) > 2 && a[0] == '-' && a[1] != '-' && strings.HasSuffix(a, "m") && !strings.HasPrefix(a, "-X") && !strings.HasPrefix(a, "-W")):
			if i+1 >= len(args) {
				return target{}, errors.New("no module on the python command line")
			}
			return s.module(env, args[i+1])
		case a == "-c" || a == "-":
			return target{}, errors.New("python runs code from its command line or input, not from a package")
		case pyValue[a]:
			i++
		case strings.HasPrefix(a, "-"):
		default:
			p := at(cwd, a)
			if p == "" {
				return target{}, errors.New("relative script path, and the working directory is not known")
			}
			if e := s.venvOf(p); e != nil {
				env = e // a start script belongs to the environment it is in
			}
			return s.pyScript(env, p, args[i+1:], cwd)
		}
	}
	return target{}, errors.New("no script or module on the python command line")
}

func (s *scanner) module(env *pyEnv, mod string) (target, error) {
	rel := strings.ReplaceAll(mod, ".", "/")
	for _, site := range env.sites {
		for _, f := range []string{"/__main__.py", "/__init__.py", ".py"} {
			if d := env.files[path.Join(site, rel+f)]; d != "" {
				return target{roots: []string{d}, env: env}, nil
			}
		}
	}
	return target{}, errors.New("no installed Python package contains the module it starts")
}

// pyScript handles a script, which is a package's start script or local code.
func (s *scanner) pyScript(env *pyEnv, p string, args []string, cwd string) (target, error) {
	real, err := s.fs.EvalSymlinks(p)
	if err != nil {
		return target{}, errors.New("its program file does not exist or cannot be read")
	}
	d := env.files[real]
	if d == "" {
		d = env.files[p]
	}
	if d == "" {
		for _, x := range env.all() { // installed without a file list
			if len(s.record(x)) == 0 && s.declares(x, path.Base(p)) {
				d = x
			}
		}
	}
	if d == "" {
		return s.pyLocal(env, real)
	}
	t := target{roots: []string{d}, env: env}
	// "mcp run server.py": the server is the user's file, not the package
	for _, a := range args {
		f, _, _ := strings.Cut(a, ".py:")
		if f != a {
			f += ".py"
		}
		if f = at(cwd, f); strings.HasSuffix(f, ".py") && s.isFile(f) {
			if l, err := s.pyLocal(env, f); err == nil {
				t.roots = append(t.roots, l.roots...)
				t.gaps = append(t.gaps, l.gaps...)
			}
			break
		}
	}
	return t, nil
}

func (s *scanner) declares(dist, script string) bool {
	b, _ := readFile(s.fs, path.Join(dist, "entry_points.txt"), maxManifest)
	return regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(script) + `\s*=`).Match(b)
}

// pyLocal describes a script that is not from an installed package: the
// project it belongs to, or the one file.
func (s *scanner) pyLocal(env *pyEnv, script string) (target, error) {
	t := target{env: env}
	project := ""
	p := &Package{Type: "pypi", fs: s.fs, codeDir: script, Local: true, Dir: script, Name: path.Base(script)}
	for d := path.Dir(script); d != "/" && d != "." && !s.aboveHome(d); d = path.Dir(d) {
		if n, ok := s.pyproject(d); ok {
			project = d
			p.codeDir = d
			p.Dir, p.Name = path.Join(d, "pyproject.toml"), n
			break
		}
	}
	if old := s.pkgs[p.Dir]; old != nil {
		p = old
	} else if project == "" {
		if sum, _, err := s.hashFile(script, maxPkgBytes); err == nil {
			p.Fingerprint = hex.EncodeToString(sum)
		}
		p.Gaps = append(p.Gaps, "a single script: other local files it imports are not listed")
	} else if sum, err := s.fingerprint(project, skipPackage(true)); err != nil {
		p.Gaps = append(p.Gaps, "files could not be fingerprinted: "+err.Error())
	} else {
		p.Fingerprint = sum
	}
	s.pkgs[p.Dir] = p
	if env.venv {
		p.Deps = uniq(append(p.Deps, env.all()...))
	} else {
		t.gaps = append(t.gaps, "it runs with a shared Python, so which of its packages it uses is not known")
	}
	t.roots = []string{p.Dir}
	return t, nil
}

func (s *scanner) pyproject(dir string) (string, bool) {
	b, err := readFile(s.fs, path.Join(dir, "pyproject.toml"), maxManifest)
	if err != nil {
		return "", false
	}
	// ponytail: a regular expression, not a TOML parser, because only the
	// name is needed. When it does not match, the folder name is used.
	if m := projectRE.FindSubmatch(b); m != nil {
		if n := projNameRE.FindSubmatch(m[1]); n != nil && pyNameRE.Match(n[1]) {
			return string(n[1]), true
		}
	}
	return path.Base(dir), true
}

// uv handles uvx, "uv tool run" and "uv run".
func (s *scanner) uv(args []string, cwd string) (target, error) {
	global, rest := options(args, uvValue)
	switch {
	case len(rest) > 1 && rest[0] == "tool" && rest[1] == "run":
		return s.uvx(rest[2:], global)
	case len(rest) > 0 && rest[0] == "run":
		return s.uvRun(global, rest[1:], cwd)
	}
	return target{}, errors.New("uv " + first(rest) + " is not supported yet")
}

func (s *scanner) uvx(args []string, global ...map[string][]string) (target, error) {
	opt, rest := options(args, uvValue)
	opts := append(global, opt)
	if len(rest) == 0 {
		return target{}, errors.New("no package on the uvx command line")
	}
	cmd, spec := rest[0], rest[0]
	if from := last(opt["--from"]); from != "" {
		spec = from
	} else if n, _, _ := pyRequirement(spec); n != "" {
		cmd = n
	}
	with := withOf(opt)
	cache := s.env.UVCache
	if c := last(opt["--cache-dir"]); path.IsAbs(c) {
		cache = c
	}
	var dirs []string
	if name, _, _ := pyRequirement(spec); name != "" && len(with) == 0 {
		dirs = append(dirs, path.Join(s.env.UVTools, normPy(name)))
	}
	t, err := s.cachedTool("uvx", dirs, path.Join(cache, "archive-v0"), cmd, spec, with)
	t.start = s.startTool(t.env, cmd, rest[1:])
	if err != nil {
		t.planned = planned("pypi", append([]string{spec}, withSpecs(opt)...))
	}
	t.from = s.uvIndexes("", opts...)
	return t, err
}

func withSpecs(opt map[string][]string) []string {
	var out []string
	for _, w := range append(append([]string{}, opt["--with"]...), opt["-w"]...) {
		out = append(out, strings.Split(w, ",")...)
	}
	return out
}

func withOf(opt map[string][]string) []string {
	var out []string
	for _, x := range withSpecs(opt) {
		if n, _, _ := pyRequirement(x); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// pyRequirement splits "name[extra]==1.2" or "name@1.2". The name is "" for
// an address or a folder.
func pyRequirement(spec string) (name, version string, exact bool) {
	m := regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$`).FindStringSubmatch(spec)
	if m == nil || strings.Contains(spec, "://") || strings.Contains(spec, "/") {
		return "", "", false
	}
	v := strings.TrimSpace(m[3])
	for _, op := range []string{"===", "==", "@"} {
		if x, ok := strings.CutPrefix(v, op); ok {
			x = strings.TrimSpace(x)
			return m[1], x, regexp.MustCompile(`^[0-9][0-9A-Za-z.!+_-]*$`).MatchString(x)
		}
	}
	return m[1], v, false
}

const cachedCopies = "cached copies that fit; the newest is listed"

// cachedTool finds the environment uvx or pipx made for a command. Its folder
// name cannot be computed, so every cached one is checked for the command.
func (s *scanner) cachedTool(tool string, installed []string, cache, cmd, spec string, with []string) (target, error) {
	name, version, exact := pyRequirement(spec)
	var t target
	if !exact {
		t.notes = append(t.notes, "the version is not pinned, so "+tool+" can download a newer one later")
	}
	fits := func(prefix string) (string, *pyEnv) {
		env := s.venvAt(prefix)
		if env == nil {
			return "", nil
		}
		d := env.files[path.Join(prefix, "bin", cmd)]
		if d == "" && name != "" { // a tool can start another command name
			d = env.dists[normPy(name)]
		}
		if d == "" || (name != "" && env.dists[normPy(name)] == "") {
			return "", nil
		}
		root := d
		if name != "" {
			root = env.dists[normPy(name)]
		}
		p := s.load(root)
		if exact && p.Version != version || name == "" && !sameSource(p.Resolved, spec) {
			return "", nil
		}
		for _, w := range with {
			if env.dists[normPy(w)] == "" {
				return "", nil
			}
		}
		// Another tool can have this one as a dependency; that environment
		// was not made for it.
		for _, x := range env.all() {
			for _, y := range s.load(x).Deps {
				if y == root && x != root && !depends(s, root, x) {
					return "", nil
				}
			}
		}
		return root, env
	}
	use := func(root string, env *pyEnv) (target, error) {
		t.roots, t.env = []string{root}, env
		for _, w := range with {
			t.roots = append(t.roots, env.dists[normPy(w)])
		}
		t.roots = uniq(t.roots)
		return t, nil
	}
	for _, d := range installed {
		if r, err := s.fs.EvalSymlinks(d); err == nil {
			if root, env := fits(r); env != nil {
				t.notes = []string{tool + " runs the installed copy"}
				return use(root, env)
			}
		}
	}
	type found struct {
		root string
		env  *pyEnv
		time int64
	}
	var all []found
	ents, _ := s.fs.ReadDir(cache)
	for _, e := range ents {
		prefix, err := s.fs.EvalSymlinks(path.Join(cache, e.Name()))
		if err != nil {
			continue
		}
		if st, err := s.fs.Stat(path.Join(prefix, "pyvenv.cfg")); err == nil {
			if root, env := fits(prefix); env != nil {
				all = append(all, found{root, env, st.ModTime().UnixNano()})
			}
		}
	}
	if len(all) == 0 {
		return target{}, errors.New("not downloaded yet: " + tool + " fetches it at the first start, so its files cannot be checked before")
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].time > all[j].time })
	if len(all) > 1 {
		t.gaps = append(t.gaps, fmt.Sprintf("%s has %d "+cachedCopies, tool, len(all)))
	}
	return use(all[0].root, all[0].env)
}

func (s *scanner) startTool(env *pyEnv, cmd string, args []string) []string {
	if env == nil || strings.Contains(cmd, "/") {
		return nil
	}
	if p := path.Join(env.prefix, "bin", cmd); s.isFile(p) {
		return append([]string{p}, args...)
	}
	return nil
}

func depends(s *scanner, from, to string) bool {
	for _, d := range s.load(from).Deps {
		if d == to {
			return true
		}
	}
	return false
}

// sameSource compares "git+https://host/a/b.git@ref" with a recorded address.
func sameSource(resolved, spec string) bool {
	if i := strings.Index(spec, " @ "); i >= 0 {
		spec = spec[i+3:]
	}
	clean := func(u string) string {
		u, _, _ = strings.Cut(strings.TrimPrefix(publicURL(u), "git+"), "#")
		if i := strings.LastIndex(u, "@"); i > strings.LastIndex(u, "/") {
			u = u[:i]
		}
		return strings.TrimSuffix(strings.TrimSuffix(u, "/"), ".git")
	}
	return resolved != "" && clean(resolved) == clean(spec)
}

func (s *scanner) pipx(args []string) (target, error) {
	if len(args) == 0 || args[0] != "run" {
		return target{}, errors.New("pipx " + first(args) + " is not supported yet")
	}
	opt, rest := options(args[1:], pipxVal)
	if len(rest) == 0 {
		return target{}, errors.New("no package on the pipx command line")
	}
	cmd, spec := rest[0], rest[0]
	if x := last(opt["--spec"]); x != "" {
		spec = x
	} else if n, _, _ := pyRequirement(spec); n != "" {
		cmd = n
	}
	var t target
	var err error
	for _, c := range []string{".cache/pipx", "Library/Caches/pipx", ".local/pipx/.cache"} {
		if t, err = s.cachedTool("pipx", nil, path.Join(s.env.Home, c), cmd, spec, withOf(opt)); err == nil {
			t.start = s.startTool(t.env, cmd, rest[1:])
			t.from = s.pipIndexes(opt)
			return t, nil
		}
	}
	t.from = s.pipIndexes(opt)
	t.planned = planned("pypi", append([]string{spec}, withSpecs(opt)...))
	return t, err
}

// uvRun handles "uv run": a command in the environment of a project.
func (s *scanner) uvRun(global map[string][]string, args []string, cwd string) (t target, err error) {
	opt, rest := options(args, uvValue)
	project := ""
	defer func() { t.from = s.uvIndexes(project, global, opt) }()
	for _, o := range []map[string][]string{global, opt} {
		if d := last(o["--directory"]); d != "" {
			cwd = at(cwd, d)
		}
	}
	module := false
	for _, k := range []string{"-m", "--module"} {
		if _, ok := opt[k]; ok {
			module = true
		}
	}
	if len(rest) == 0 {
		return target{}, errors.New("no command on the uv command line")
	}
	project = cwd
	for _, o := range []map[string][]string{global, opt} {
		if d := last(o["--project"]); d != "" {
			project = at(cwd, d)
		}
	}
	if project == "" && path.IsAbs(rest[0]) {
		project = path.Dir(rest[0]) // uv looks there for a script's project
	}
	var gaps []string
	var missing []*Package
	if with := withOf(opt); len(with) > 0 {
		if t, err := s.cachedTool("uv", nil, path.Join(s.env.UVCache, "archive-v0"), rest[0], with[0], with); err == nil {
			for _, a := range rest[1:] {
				f, _, _ := strings.Cut(a, ":")
				if f = at(cwd, f); strings.HasSuffix(f, ".py") && s.isFile(f) {
					if l, err := s.pyLocal(t.env, f); err == nil {
						t.roots = append(t.roots, l.roots...)
					}
					break
				}
			}
			return t, nil
		}
		gaps = append(gaps, "the packages added with --with are not listed")
		missing = planned("pypi", withSpecs(opt))
	}
	if project == "" {
		return target{planned: missing}, errors.New("the project folder it runs in is not known")
	}
	var env *pyEnv
	for d := project; path.IsAbs(d); d = path.Dir(d) {
		if env = s.venvAt(path.Join(d, ".venv")); env != nil || d == "/" {
			project = d
			break
		}
	}
	if env == nil {
		return target{planned: missing}, errors.New("its environment does not exist yet: uv makes it at the first start")
	}
	bin := path.Join(project, ".venv/bin")
	var start []string
	switch cmd := rest[0]; {
	case module:
		t, err = s.module(env, cmd)
		start = append([]string{path.Join(bin, "python"), "-m"}, rest...)
	case pythonRE.MatchString(path.Base(cmd)):
		t, err = s.python(env, rest[1:], cwd)
		start = append([]string{path.Join(bin, "python")}, rest[1:]...)
	case strings.HasSuffix(cmd, ".py"):
		t, err = s.python(env, rest, cwd)
		start = append([]string{path.Join(bin, "python")}, rest...)
	default:
		p := path.Join(project, ".venv/bin", cmd)
		if !s.isFile(p) {
			return target{planned: missing}, errors.New("its command is not in the project's environment")
		}
		t, err = s.pyScript(env, p, rest[1:], cwd)
		start = append([]string{p}, rest[1:]...)
	}
	t.gaps = append(t.gaps, gaps...)
	t.planned = missing
	if len(gaps) == 0 {
		t.start, t.dir = start, cwd
	}
	return t, err
}
