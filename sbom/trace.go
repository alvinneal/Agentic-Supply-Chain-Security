package sbom

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"path"
	"regexp"
	"sort"
	"strings"
)

type target struct {
	roots []string
	notes []string
	gaps  []string
	env   *pyEnv // for Python: where it imports from
	image *containerRun

	// How to start exactly these files, without npx or uvx, which could
	// fetch others. Empty if that is not known.
	start []string
	dir   string // working directory, if the command sets one

	from []string // warnings about where its installer downloads from

	planned []*Package // not on this machine; set along with an error too
}

// planned describes the packages a start would download. One that is not
// given by name, such as an address, has no Name: it can hold a password.
func planned(typ string, specs []string) []*Package {
	var out []*Package
	for _, spec := range specs {
		p := &Package{Type: typ}
		if typ == "pypi" {
			name, version, exact := pyRequirement(spec)
			if pyNameRE.MatchString(name) {
				p.Name = name
				if exact {
					p.Version = version
				}
			}
		} else {
			// "any-name@npm:real-name@1.0.0" installs real-name.
			if i := strings.Index(spec, "@npm:"); i > 0 {
				spec = spec[i+len("@npm:"):]
			}
			name, version := spec, ""
			if i := strings.LastIndex(spec, "@"); i > 0 {
				name, version = spec[:i], spec[i+1:]
			}
			if packageNameRE.MatchString(name) {
				p.Name = name
				if exactVersionRE.MatchString(version) {
					p.Version = strings.TrimPrefix(version, "v")
				}
			}
		}
		if p.Name == "" { // only for where it comes from; without passwords
			if _, u, ok := strings.Cut(spec, " @ "); ok {
				spec = u
			} else if i := strings.Index(spec, "@"); i > 0 && strings.Contains(spec[i:], "://") && !strings.Contains(spec[:i], ":") {
				spec = spec[i+1:]
			}
			if typ == "npm" && githubRE.MatchString(spec) {
				spec = "https://github.com/" + strings.TrimPrefix(spec, "github:")
			}
			p.Resolved = publicURL(spec)
		}
		p.Dir = "not downloaded: " + typ + " " + p.Name + "@" + p.Version
		out = append(out, p)
	}
	return out
}

// npm takes "user/repository" to be on GitHub.
var githubRE = regexp.MustCompile(`^(github:)?[A-Za-z0-9_-]+/[A-Za-z0-9._-]+(#[^\s]*)?$`)

var exactVersionRE = regexp.MustCompile(`^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?$`)

// trace finds the package a server is started from, without starting it.
func (s *scanner) trace(v Server) (target, error) {
	if v.Dir != "" {
		return s.local(v.Dir)
	}
	if v.Command == "" {
		if v.URL != "" {
			return target{}, errors.New("remote server: its code is not on this machine")
		}
		return target{}, errors.New("the command that starts it is not known")
	}
	return s.command(v.Command, v.Args, v.Cwd)
}

func (s *scanner) command(cmd string, args []string, cwd string) (target, error) {
	base := strings.ToLower(path.Base(cmd))
	switch base {
	case "agentguard": // our own launcher: what counts is what it starts
		for i, a := range args {
			if a == "--" && i+1 < len(args) {
				return s.command(args[i+1], args[i+2:], cwd)
			}
		}
		return target{}, errors.New("no command after -- on the agentguard command line")
	case "npx", "npx-cli.js":
		return s.npx(args, cwd)
	case "npm", "npm-cli.js":
		if len(args) > 0 && (args[0] == "exec" || args[0] == "x") {
			return s.npx(args[1:], cwd)
		}
		return target{}, errors.New("npm " + first(args) + " is not supported yet")
	case "node", "nodejs", "tsx", "ts-node":
		script, rest := nodeScript(args)
		if script == "" {
			return target{}, errors.New("no script file on the node command line")
		}
		if b := path.Base(script); b == "npx" || b == "npx-cli.js" || b == "npm" || b == "npm-cli.js" {
			return s.command(b, rest, cwd)
		}
		if !path.IsAbs(script) {
			if cwd == "" {
				return target{}, errors.New("relative script path, and the working directory is not known")
			}
			script = path.Join(cwd, script)
		}
		t, err := s.fromFile(script, true)
		if node := s.find(cmd, cwd); node != "" && base != "tsx" && base != "ts-node" && !loadsMore(args) {
			t.start = append([]string{node}, args...)
		}
		return t, err
	case "bunx", "bun", "pnpm", "pnpx", "yarn", "deno":
		return target{}, errors.New(base + " is not supported yet")
	case "uvx":
		return s.uvx(args)
	case "uv":
		return s.uv(args, cwd)
	case "pipx":
		return s.pipx(args)
	case "docker", "podman", "nerdctl":
		return container(base, args)
	case "sh", "bash", "zsh", "dash", "env", "cmd", "cmd.exe":
		return target{}, errors.New("started through " + base + ", which hides the real command")
	}
	p := s.find(cmd, cwd)
	if pythonRE.MatchString(base) {
		if p == "" {
			// The script can still name its environment.
			return s.python(s.pyEnv(false, nil), args, cwd)
		}
		t, err := s.python(s.interpreter(p), args, cwd)
		if err == nil {
			t.start = append([]string{p}, args...)
		}
		return t, err
	}
	if p == "" {
		if strings.Contains(cmd, "/") {
			return target{}, errors.New("relative command path, and the working directory is not known")
		}
		return target{}, errors.New("its command is not on PATH")
	}
	t, err := s.program(p, args, cwd)
	t.start = s.startFile(p, args)
	return t, err
}

// loadsMore reports whether node is told to load code besides the script.
func loadsMore(args []string) bool {
	for _, a := range args {
		f, _, _ := strings.Cut(a, "=")
		if !strings.HasPrefix(a, "-") {
			return false
		}
		if nodeValue[f] && f != "-C" && f != "--conditions" {
			return true
		}
	}
	return false
}

// startFile is the command line for a program file. A script for node is
// given to the node on PATH, as "#!/usr/bin/env node" does.
func (s *scanner) startFile(p string, args []string) []string {
	real, err := s.fs.EvalSymlinks(p)
	if err != nil {
		return nil
	}
	f := strings.Fields(strings.TrimPrefix(s.shebang(real), "#!"))
	for i, w := range f {
		if path.Base(w) == "node" {
			if node := s.find("node", ""); node != "" {
				return append(append([]string{node}, f[i+1:]...), append([]string{real}, args...)...)
			}
			return nil
		}
	}
	return append([]string{p}, args...)
}

// npmBin finds the program of a package that npx starts: the one called name,
// or if that is empty the only one, or the one called like the package.
func (s *scanner) npmBin(root, name string) string {
	m, err := s.manifest(root)
	if err != nil {
		return ""
	}
	full := text(m["name"])
	short := full[strings.LastIndex(full, "/")+1:]
	bins := map[string]string{}
	for k, v := range object(m["bin"]) {
		bins[k] = text(v)
	}
	if b := text(m["bin"]); b != "" {
		bins[short] = b
	}
	if name == "" {
		same := map[string]bool{}
		for _, b := range bins {
			same[path.Clean(b)] = true
		}
		if len(same) == 1 {
			return s.within(root, keys(same)[0])
		}
		name = short
	}
	if bins[name] == "" {
		return ""
	}
	return s.within(root, bins[name])
}

func (s *scanner) startBin(root, name string, args []string) []string {
	if p := s.npmBin(root, name); p != "" {
		return s.startFile(p, args)
	}
	return nil
}

func (s *scanner) within(root, rel string) string {
	p, err := s.fs.EvalSymlinks(path.Join(root, rel))
	if err != nil || !inside(p, root) || !s.isFile(p) {
		return ""
	}
	return p
}

// find returns the full path of a command, or "".
func (s *scanner) find(cmd, cwd string) string {
	if strings.Contains(cmd, "/") {
		return at(cwd, cmd)
	}
	for _, d := range s.pathDirs() {
		if p := path.Join(d, cmd); s.isFile(p) {
			return p
		}
	}
	return ""
}

// program finds the package behind a program file that is started directly.
func (s *scanner) program(p string, args []string, cwd string) (target, error) {
	if real, err := s.fs.EvalSymlinks(p); err == nil && !strings.Contains(real, "/node_modules/") {
		if env := s.venvOf(p); env != nil {
			return s.pyScript(env, p, args, cwd)
		}
		if f := strings.Fields(strings.TrimPrefix(s.shebang(real), "#!")); len(f) > 0 {
			interp := f[0]
			if path.Base(interp) == "env" {
				interp = s.find(f[len(f)-1], "")
			}
			if pythonRE.MatchString(path.Base(interp)) {
				return s.pyScript(s.interpreter(interp), p, args, cwd)
			}
		}
	}
	return s.fromFile(p, false)
}

// first returns a word of a command line only if it is plain enough to print.
func first(args []string) string {
	if len(args) > 0 && packageNameRE.MatchString(args[0]) {
		return args[0]
	}
	return "command"
}

func (s *scanner) pathDirs() []string {
	var out []string
	for _, d := range strings.Split(s.env.Path, ":") {
		if path.IsAbs(d) {
			out = append(out, path.Clean(d))
		}
	}
	return out
}

func (s *scanner) isFile(p string) bool {
	st, err := s.fs.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// Options of node and npx whose value is the next argument.
var (
	nodeValue = map[string]bool{"-r": true, "--require": true, "--import": true, "--loader": true, "--experimental-loader": true, "-C": true, "--conditions": true, "--env-file": true, "--tsconfig": true}
	npxFlag   = set("-- -y --yes --no --no-install -q --quiet -s --silent -d --verbose --offline --prefer-offline --prefer-online --ignore-scripts --no-audit --no-fund --no-update-notifier --ignore-existing --force -f --legacy-peer-deps")
	npxValue  = map[string]bool{"--registry": true, "--cache": true, "--prefix": true, "--userconfig": true, "--loglevel": true, "-w": true, "--workspace": true}
)

func nodeScript(args []string) (string, []string) {
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case nodeValue[a]:
			i++
		case a == "-e" || a == "--eval" || a == "-p" || a == "--print":
			return "", nil
		case a == "--" || strings.HasPrefix(a, "-"):
		default:
			return a, args[i+1:]
		}
	}
	return "", nil
}

// fromFile finds the package that contains a program or script.
func (s *scanner) fromFile(p string, isScript bool) (target, error) {
	real, err := s.fs.EvalSymlinks(p)
	if err != nil {
		return target{}, errors.New("its program file does not exist or cannot be read")
	}
	if i := strings.LastIndex(real, "/node_modules/"); i >= 0 {
		i += len("/node_modules/")
		parts := strings.SplitN(real[i:], "/", 3)
		n := 1
		if strings.HasPrefix(parts[0], "@") {
			n = 2
		}
		if len(parts) > n {
			return target{roots: []string{real[:i] + strings.Join(parts[:n], "/")}}, nil
		}
	}
	if !isScript && !strings.Contains(s.shebang(real), "node") {
		return target{}, errors.New("not a Node.js or Python program, so its packages are not known")
	}
	return s.local(path.Dir(real))
}

// shebang returns the "#!" line of a script, or "".
func (s *scanner) shebang(p string) string {
	rc, err := s.fs.Open(p)
	if err != nil {
		return ""
	}
	defer rc.Close()
	b := make([]byte, 256)
	n, _ := rc.Read(b)
	l, _, _ := bytes.Cut(b[:n], []byte("\n"))
	if !bytes.HasPrefix(l, []byte("#!")) {
		return ""
	}
	return string(l)
}

// local finds the nearest package around dir. It stops at the home folder:
// a stray package.json there must not make us fingerprint all of it.
func (s *scanner) local(dir string) (target, error) {
	dir, err := s.fs.EvalSymlinks(dir)
	if err != nil {
		return target{}, errors.New("its folder does not exist or cannot be read")
	}
	if env := s.venvAt(dir); env != nil {
		return target{roots: env.all(), env: env}, nil
	}
	for d := dir; d != "/" && d != "." && !s.aboveHome(d); d = path.Dir(d) {
		if m, err := s.manifest(d); err == nil && text(m["name"]) != "" {
			return target{roots: []string{d}}, nil
		}
		if _, ok := s.pyproject(d); ok {
			env := s.venvAt(path.Join(d, ".venv"))
			if env == nil {
				return target{}, errors.New("a Python project without an environment (.venv), so its packages are not known")
			}
			return s.pyLocal(env, path.Join(d, "pyproject.toml"))
		}
	}
	return target{}, errors.New("its script does not belong to a package (no package.json with a name)")
}

// aboveHome reports whether d is the home folder or contains it.
func (s *scanner) aboveHome(d string) bool {
	home := s.env.Home
	if h, err := s.fs.EvalSymlinks(home); err == nil {
		home = h
	}
	return strings.HasPrefix(home+"/", strings.TrimSuffix(d, "/")+"/")
}

// npx follows npm's own order: a program or package installed in the
// project, then one installed globally, then the npx cache.
func (s *scanner) npx(args []string, cwd string) (target, error) {
	t, odd, err := s.npxArgs(args, cwd)
	if err != nil { // the lockfile says where an installed one came from
		t.from = s.npmIndexes(registryOptions(args), cwd)
	}
	if odd {
		// What follows an unknown option can be its value, even a password,
		// and not a package. It must not be shown.
		for _, p := range t.planned {
			p.Name, p.Version, p.Resolved, p.Dir = "", "", "", "not downloaded: npm"
		}
	}
	return t, err
}

// registryOptions returns the values of --registry and --@scope:registry
// before the package.
func registryOptions(args []string) []string {
	var out []string
	for i := 0; i < len(args) && strings.HasPrefix(args[i], "-"); i++ {
		f, val, ok := strings.Cut(args[i], "=")
		if !ok && (npxValue[f] || f == "-p" || f == "--package" || f == "-c" || f == "--call") && i+1 < len(args) {
			i++
			val = args[i]
		}
		if strings.HasSuffix(f, "registry") {
			out = append(out, val)
		}
	}
	return out
}

func (s *scanner) npxArgs(args []string, cwd string) (t target, odd bool, err error) {
	cache := s.env.NpmCache
	var specs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		flag, val, hasVal := strings.Cut(a, "=")
		if a == "-p" || a == "--package" || a == "-c" || a == "--call" || npxValue[a] {
			if i++; i < len(args) {
				val, hasVal = args[i], true
			}
		}
		switch {
		case !hasVal && !strings.HasPrefix(a, "-"):
			if len(specs) == 0 {
				t, err = s.npxPackage([]string{a}, cache, cwd, true)
				if len(t.roots) == 1 {
					t.start = s.startBin(t.roots[0], "", args[i+1:])
				}
				return t, odd, err
			}
			t, err = s.npxPackage(specs, cache, cwd, false)
			for _, r := range t.roots {
				if t.start == nil {
					t.start = s.startBin(r, a, args[i+1:])
				}
			}
			return t, false, err
		case hasVal && (flag == "-p" || flag == "--package"):
			specs = append(specs, val)
		case flag == "--cache":
			cache = val
		case !strings.HasPrefix(a, "-"): // a package or command with "=" in it
			return target{}, odd, errors.New("the npx command line could not be understood")
		case !hasVal && !npxFlag[a]:
			odd = true
		}
	}
	if len(specs) == 0 {
		return target{}, odd, errors.New("no package on the npx command line")
	}
	t, err = s.npxPackage(specs, cache, cwd, false)
	return t, false, err
}

func (s *scanner) npxPackage(specs []string, cache, cwd string, bare bool) (target, error) {
	name, version := specs[0], ""
	if i := strings.LastIndex(name, "@"); i > 0 {
		name, version = name[:i], name[i+1:]
	}
	exact := exactVersionRE.MatchString(version)
	var t target
	if !exact {
		t.notes = append(t.notes, "the version is not pinned, so npx can download a newer one at the next start")
	}
	if len(specs) == 1 && packageNameRE.MatchString(name) && (version == "" || exact) {
		// ponytail: a range or tag needs npm's version rules, so those only
		// match the cache. Add them if servers installed that way show up.
		if dir, note, ok := s.installed(name, version, cwd, bare); ok {
			return target{roots: []string{dir}, notes: note}, nil
		}
	}

	dir := path.Join(cache, "_npx", npxFolder(specs...))
	if r, err := s.fs.EvalSymlinks(dir); err == nil {
		dir = r
	}
	m, err := s.manifest(dir)
	if err != nil {
		return target{planned: planned("npm", specs)}, errors.New("not downloaded yet: npx fetches it at the first start, so its files cannot be checked before")
	}
	for dep := range object(m["dependencies"]) {
		d := path.Join(dir, "node_modules", dep)
		if !packageNameRE.MatchString(dep) || !s.isDir(d) {
			continue
		}
		if r, err := s.fs.EvalSymlinks(d); err == nil {
			t.roots = append(t.roots, r)
		}
	}
	if len(t.roots) == 0 {
		return target{}, errors.New("its npx cache folder is empty or damaged")
	}
	sort.Strings(t.roots)
	if exact && len(specs) == 1 && s.version(t.roots[0]) != strings.TrimPrefix(version, "v") {
		t.gaps = append(t.gaps, "the config asks for version "+version+", but the npx cache holds another one")
	}
	return t, nil
}

func (s *scanner) version(dir string) string {
	m, _ := s.manifest(dir)
	return text(m["version"])
}

// npxFolder is the name npx gives the cache folder of a set of packages.
func npxFolder(specs ...string) string {
	sorted := append([]string{}, specs...)
	sort.Strings(sorted)
	sum := sha512.Sum512([]byte(strings.Join(sorted, "\n")))
	return hex.EncodeToString(sum[:])[:16]
}

// installed looks for a package npx would run without downloading it.
func (s *scanner) installed(name, version, cwd string, bare bool) (string, []string, bool) {
	try := func(bin, modules, note string) (string, []string, bool) {
		if bare && version == "" {
			if t, err := s.fromFile(path.Join(bin, name), false); err == nil {
				return t.roots[0], []string{note}, true
			}
		}
		if d := path.Join(modules, name); s.isDir(d) {
			if r, err := s.fs.EvalSymlinks(d); err == nil && (version == "" || s.version(r) == strings.TrimPrefix(version, "v")) {
				return r, []string{note}, true
			}
		}
		return "", nil, false
	}
	for d := cwd; path.IsAbs(d); d = path.Dir(d) {
		nm := path.Join(d, "node_modules")
		if r, n, ok := try(path.Join(nm, ".bin"), nm, "npx runs the copy installed in the project"); ok {
			return r, n, true
		}
		if d == "/" {
			break
		}
	}
	for _, d := range s.pathDirs() {
		if nm := path.Join(d, "../lib/node_modules"); s.isDir(nm) {
			if r, n, ok := try(d, nm, "npx runs the globally installed copy"); ok {
				return r, n, true
			}
		}
	}
	return "", nil, false
}
