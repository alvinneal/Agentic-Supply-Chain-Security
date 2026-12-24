// Package sbom lists the packages behind the MCP servers that AI agents start,
// from npm, Python and container images: which package a server comes from,
// everything that package loads, and a fingerprint of the files that are
// really there.
//
// It only reads files. It never runs a server, a package manager or docker,
// and never uses the network.
package sbom

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

// Server is one MCP server to examine.
type Server struct {
	ID      string
	Name    string
	Agents  []string // agents that start it
	Command string
	Args    []string
	Cwd     string
	URL     string
	Dir     string // package directory, when it is already known
	Addon   string // the plugin or extension that brings it
	Off     bool   // that add-on is turned off
	// AnyCwd is set if it may be started from any folder, so that the folder
	// is not part of what is approved.
	AnyCwd bool
}

// Package is one installed package, or a container image.
type Package struct {
	Type    string // npm, pypi, deb, apk, oci (a container image), or the kind of an add-on
	Name    string
	Version string
	Dir     string // real path
	// Local is set for code that is not an installed package, such as the
	// user's own project. Its name says nothing about the public package of
	// that name.
	Local bool
	// Undeclared is set when no package lists it as a dependency.
	Undeclared     bool
	InstallScripts []string // names of scripts npm runs at install time
	StartupFiles   []string // .pth files with code Python runs at every start
	ImageID        string   // of a container image that was examined
	// Integrity and Resolved come from the lockfile, or from the installer's
	// notes for Python. Integrity covers the downloaded archive, not the files
	// on disk now.
	Integrity string
	Resolved  string
	Commit    string // Git commit a plugin was installed from
	// Fingerprint is a SHA-256 over every file of the package on disk. It
	// changes when a file is edited after the install.
	Fingerprint string
	Deps        []string // Dirs of the packages it loads
	Gaps        []string // what could not be read or does not add up

	extras     []string // Dirs found in its node_modules
	lockErr    string
	distro     string
	qualifiers string // for the package URL
	root       string // folder of an add-on; Dir is its main file
	subpath    string // of a plugin in its repository
	file       bool   // Dir is a single file
	release    string // of the Linux distribution
	// Security databases know the source package a system package is built from.
	source, sourceVersion string

	// For CheckCode: where its files are, if that is not Dir.
	fs      FS
	code    []string
	codeDir string
}

// Result is what was found for one server.
type Result struct {
	Server   Server
	Resolved bool
	Reason   string   // why it is not resolved
	Roots    []string // Dirs of the packages the server starts from
	Packages []string // Dirs of all packages, roots included
	Notes    []string // true but not a gap, e.g. the version is not pinned
	Gaps     []string // blind spots in this result
	Planned  []string // keys in Report.Planned: what its next start downloads
}

// Report is the outcome of a scan.
type Report struct {
	Results  []Result
	Packages map[string]*Package // by Dir
	Addons   []*Addon
	// Packages that are named by a server but not on this machine. The
	// version is empty if it is not pinned.
	Planned map[string]*Package
	// Set by CheckVulnerabilities.
	Vulnerabilities []Vulnerability
	Checked         *Checked
	// Set by CheckCode.
	Code        []CodeFinding
	CodeChecked *CodeCheck
}

// Env is the part of the environment that decides which package is started.
type Env struct {
	Home     string
	Path     string // $PATH
	NpmCache string // default: Home/.npm
	UVCache  string // default: Home/.cache/uv
	UVTools  string // default: Home/.local/share/uv/tools

	ClaudeDir     string            // default: Home/.claude
	ClaudePlugins string            // default: ClaudeDir/plugins
	Config        string            // default: Home/.config
	OllamaModels  string            // searched besides the usual folders
	HuggingFace   string            // default: Home/.cache/huggingface/hub
	Project       string            // look only at this project, not at all that Claude Code knows
	Indexes       map[string]string // variables that say where to download from
	HashModels    bool              // also check large model files, which takes long
}

type scanner struct {
	fs      FS
	env     Env
	images  []*Image
	pkgs    map[string]*Package
	locks   map[string]*lockfile
	envs    map[string]*pyEnv
	envOf   map[string]*pyEnv // by .dist-info folder
	records map[string][]pyFile
}

func newScanner(f FS, env Env) *scanner {
	or := func(v *string, def string) {
		if *v == "" {
			*v = path.Join(env.Home, def)
		}
	}
	or(&env.NpmCache, ".npm")
	or(&env.UVCache, ".cache/uv")
	or(&env.UVTools, ".local/share/uv/tools")
	return &scanner{fs: f, env: env, pkgs: map[string]*Package{}, locks: map[string]*lockfile{},
		envs: map[string]*pyEnv{}, envOf: map[string]*pyEnv{}, records: map[string][]pyFile{}}
}

// Scan examines every server. One that cannot be resolved is still in the
// report, with the reason. Servers that run in a container are looked up in
// images.
func Scan(f FS, env Env, servers []Server, images ...*Image) *Report {
	return ScanAddons(f, env, nil, servers, images...)
}

// ScanAddons also examines add-ons from FindAddons and the servers they bring.
func ScanAddons(f FS, env Env, addons []*Addon, servers []Server, images ...*Image) *Report {
	servers = servers[:len(servers):len(servers)]
	for _, a := range addons {
		servers = append(servers, a.Servers...)
	}
	s := newScanner(f, env)
	s.images = images
	rep := &Report{Packages: s.pkgs, Planned: map[string]*Package{}}
	declared := map[string]bool{}
	for _, v := range servers {
		r, _ := s.examine(v, declared, rep)
		rep.Results = append(rep.Results, r)
	}
	for dir, p := range s.pkgs {
		p.Undeclared = !declared[dir]
	}
	s.addAddons(rep, addons)
	return rep
}

func (s *scanner) examine(v Server, declared map[string]bool, rep *Report) (Result, target) {
	r := Result{Server: v}
	t, err := s.trace(v)
	for _, p := range t.planned {
		rep.Planned[p.Dir] = p
		r.Planned = append(r.Planned, p.Dir)
	}
	r.Planned = uniq(r.Planned)
	if err != nil {
		r.Reason = err.Error()
	} else {
		r.Resolved, r.Roots, r.Notes = true, t.roots, t.notes
		r.Gaps = append(r.Gaps, t.gaps...)
		if t.image != nil {
			s.container(&r, t.image, declared)
		} else {
			s.closure(&r, declared)
			s.addEnv(&r, t.env)
		}
	}
	r.Notes = append(r.Notes, t.from...)
	s.checkOrigin(&r, rep)
	r.Notes = uniq(r.Notes)
	if v.Off {
		r.Notes = append(r.Notes, "turned off, with the add-on that brings it")
	}
	return r, t
}

// addEnv adds what an environment made for this server holds besides the
// packages it declares: Python can import that too.
func (s *scanner) addEnv(r *Result, env *pyEnv) {
	if env == nil {
		return
	}
	if env.venv {
		s.checkLoose(env)
		seen := map[string]bool{}
		for _, d := range r.Packages {
			seen[d] = true
		}
		extra := 0
		for _, d := range env.all() {
			if !seen[d] {
				seen[d] = true
				extra++
				for _, g := range s.load(d).Gaps {
					r.Gaps = append(r.Gaps, s.pkgs[d].Label()+": "+g)
				}
				r.Notes = append(r.Notes, startup(s.pkgs[d])...)
			}
		}
		r.Packages = keys(seen)
		if extra > 0 {
			r.Notes = append(r.Notes, fmt.Sprintf("%d packages are in its environment but it does not declare them", extra))
		}
	}
	r.Gaps = uniq(append(r.Gaps, env.gaps...))
	r.Notes = uniq(append(r.Notes, env.notes...))
}

func startup(p *Package) []string {
	var out []string
	for _, f := range p.StartupFiles {
		out = append(out, p.Label()+" runs code at every Python start: "+f)
	}
	return out
}

// closure collects every package the roots load, directly or not, plus what
// lies in their node_modules without being declared: Node.js loads that too.
func (s *scanner) closure(r *Result, declared map[string]bool) {
	seen := map[string]bool{}
	visit := func(queue []string, isDeclared bool) {
		for len(queue) > 0 {
			dir := queue[0]
			queue = queue[1:]
			if isDeclared {
				declared[dir] = true
			}
			if seen[dir] {
				continue
			}
			seen[dir] = true
			queue = append(queue, s.load(dir).Deps...)
		}
	}
	visit(r.Roots, true)
	// An npx cache folder belongs to this server alone, so everything in it
	// counts. In a shared folder the other packages are not the server's.
	for _, root := range r.Roots {
		if i := strings.Index(root, "/_npx/"); i >= 0 {
			if j := strings.Index(root[i:], "/node_modules/"); j >= 0 {
				dirs, gaps := s.children(root[:i+j])
				r.Gaps = append(r.Gaps, gaps...)
				visit(dirs, false)
			}
		}
	}
	for grown := true; grown; {
		grown = false
		for _, dir := range keys(seen) {
			for _, x := range s.pkgs[dir].extras {
				if !seen[x] {
					grown = true
					visit([]string{x}, false)
				}
			}
		}
	}
	r.Packages = keys(seen)

	npm, noIntegrity, undeclared := 0, 0, 0
	for _, dir := range r.Packages {
		p := s.pkgs[dir]
		if p.Type == "npm" {
			npm++
			if p.Integrity == "" && !p.Local {
				noIntegrity++
			}
		}
		r.Notes = append(r.Notes, startup(p)...)
		if p.lockErr != "" {
			r.Gaps = append(r.Gaps, p.lockErr)
		}
		if !declared[dir] {
			undeclared++
		}
		for _, g := range p.Gaps {
			r.Gaps = append(r.Gaps, p.Label()+": "+g)
		}
	}
	if noIntegrity > 0 {
		r.Gaps = append(r.Gaps, fmt.Sprintf("%d of %d npm packages have no download hash in a lockfile", noIntegrity, npm))
	}
	if undeclared > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("%d packages are installed but no package declares them", undeclared))
	}
	r.Gaps = uniq(r.Gaps)
}

// Label is "name@version" for display.
func (p *Package) Label() string {
	n := p.Name
	if n == "" {
		n = path.Base(p.Dir)
	}
	if p.Version != "" {
		n += "@" + p.Version
	}
	return n
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func uniq(in []string) []string {
	m := map[string]bool{}
	for _, s := range in {
		m[s] = true
	}
	return keys(m)
}
