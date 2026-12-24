package sbom

import (
	_ "embed"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// This file looks at where a package comes from: whether its name imitates a
// well-known one, and whether it was downloaded from a well-known place.

// Names that are much used, each looked up in its registry. A "!" marks those
// that are worth imitating; the others are here so that they are not taken
// for an imitation. A name that is missing is not protected.
var (
	//go:embed known/npm.txt
	knownNpm string
	//go:embed known/pypi.txt
	knownPyPI string
)

type nameList struct {
	known  map[string]bool   // names, and scopes of npm
	plain  map[string]string // without separators -> name worth imitating
	edits  map[int][]string  // names worth imitating, by length
	scopes map[int][]string  // the same for scopes
}

func newNameList(text string) *nameList {
	l := &nameList{map[string]bool{}, map[string]string{}, map[int][]string{}, map[int][]string{}}
	for _, line := range strings.Fields(text) {
		n, target := strings.CutPrefix(line, "!")
		l.known[n] = true
		scope, own, scoped := strings.Cut(n, "/")
		first := scoped && target && !slices.Contains(l.scopes[len(scope)], scope)
		if scoped {
			l.known[scope] = true
		}
		if !target {
			continue
		}
		if l.plain[plainName(n)] == "" || !scoped {
			l.plain[plainName(n)] = n
		}
		switch {
		case !scoped:
			l.edits[len(n)] = append(l.edits[len(n)], n)
		case first:
			l.scopes[len(scope)] = append(l.scopes[len(scope)], scope)
		}
		// "postmark-mcp" posed as "@activecampaign/postmark-mcp".
		if p := plainName(own); strings.Contains(own, "mcp") && len(own) >= 7 && l.plain[p] == "" {
			l.plain[p] = n
		}
	}
	return l
}

var knownNames = map[string]func() *nameList{
	"npm":  sync.OnceValue(func() *nameList { return newNameList(knownNpm) }),
	"pypi": sync.OnceValue(func() *nameList { return newNameList(knownPyPI) }),
}

var separators = strings.NewReplacer("-", "", "_", "", ".", "", "@", "", "/", "", "~", "")

func plainName(n string) string { return separators.Replace(strings.ToLower(n)) }

// lookalike returns the well-known name that this one could be taken for, or "".
func lookalike(typ, name string) string {
	if knownNames[typ] == nil || name == "" {
		return ""
	}
	l := knownNames[typ]()
	if typ == "pypi" {
		name = normPy(name)
	}
	if l.known[name] {
		return ""
	}
	near, what := l.edits, name
	if scope, _, ok := strings.Cut(name, "/"); ok {
		// Only its owner can publish in a scope, so the scope is what counts.
		if l.known[scope] {
			return ""
		}
		near, what = l.scopes, scope
	} else if k := l.plain[plainName(name)]; k != "" {
		return k
	}
	what = strings.ToLower(what)
	for n := len(what) - 1; n <= len(what)+1; n++ {
		if n < 6 { // short names are alike by chance
			continue
		}
		for _, k := range near[n] {
			if oneEdit(what, k) {
				return k
			}
		}
	}
	// A scope that is written with other separators.
	for _, l := range near {
		for _, k := range l {
			if what[0] == '@' && plainName(k) == plainName(what) {
				return k
			}
		}
	}
	return ""
}

// oneEdit reports whether a becomes b by adding, removing or changing one
// character, or by swapping two neighbours.
func oneEdit(a, b string) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	if len(b)-len(a) > 1 {
		return false
	}
	i := 0
	for i < len(a) && a[i] == b[i] {
		i++
	}
	if len(a) < len(b) {
		return a[i:] == b[i+1:]
	}
	if i == len(a) || a[i+1:] == b[i+1:] {
		return true
	}
	return i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
}

// ---- where it was downloaded from ----

// Hosts of the public registries, by type of package. Anyone can publish
// there, but what is published is seen by many, and malware lists cover it.
var registries = map[string]map[string]bool{
	"npm":  set("registry.npmjs.org registry.yarnpkg.com npm.jsr.io"),
	"pypi": set("pypi.org pypi.python.org files.pythonhosted.org download.pytorch.org download-r2.pytorch.org"),
	"oci":  set("docker.io ghcr.io quay.io gcr.io registry.k8s.io mcr.microsoft.com public.ecr.aws nvcr.io registry.gitlab.com"),
}

// Hosts where the source code of projects is kept. A package from there was
// never in a registry.
var codeHosts = set("github.com codeload.github.com raw.githubusercontent.com objects.githubusercontent.com gitlab.com bitbucket.org codeberg.org huggingface.co")

// sourceNote says what is unusual about an address something is downloaded
// from, or "". It never shows more of it than the host.
func sourceNote(typ, raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	at := printable(host)
	if p := u.Port(); p != "" && p != "443" && !(p == "80" && u.Scheme == "http") {
		at += ":" + p
		host = "" // another service than the one the name is known for
	}
	switch {
	case registries[typ][host] || registries[typ] == nil && codeHosts[host]:
	case codeHosts[host]:
		return "from " + at + " and not from a registry, so lists of known malware do not cover it"
	default:
		return "WARNING: from an unknown source: " + at
	}
	if s := strings.TrimPrefix(u.Scheme, "git+"); s == "http" || s == "git" {
		return "WARNING: from " + at + " without encryption, so others could change it on the way"
	}
	return ""
}

// ImageNotes says what is unusual about the place a container image is from.
func ImageNotes(ref string) []string {
	repo, _, _ := splitRef(ref)
	if n := sourceNote("oci", "https://"+repo); n != "" {
		return []string{strings.Replace(n, "from ", "the image is from ", 1)}
	}
	return nil
}

// checkOrigin adds what is suspicious about the origin of a server's packages.
func (s *scanner) checkOrigin(r *Result, rep *Report) {
	from := map[string][]string{} // note -> packages
	look := func(p *Package, early string) {
		if p.Local {
			return
		}
		if k := lookalike(p.Type, p.Name); k != "" {
			r.Notes = append(r.Notes, fmt.Sprintf("WARNING: %s%s %s looks like the well-known %s, but is another package", early, p.Type, p.Name, k))
		}
		raw, name := p.Resolved, p.Type+" "+p.Label()
		if p.Type == "oci" {
			raw = "https://" + p.Name
		}
		if p.Name == "" {
			name = "a package given as an address"
		}
		if n := sourceNote(p.Type, raw); n != "" {
			if rest, ok := strings.CutPrefix(n, "WARNING: "); ok {
				early, n = "WARNING: "+early, rest
			}
			from[early+"%s "+n] = append(from[early+"%s "+n], name)
		}
	}
	for _, d := range r.Packages {
		look(s.pkgs[d], "")
	}
	for _, d := range r.Planned {
		look(rep.Planned[d], "not downloaded yet: ")
	}
	for _, n := range sortedKeys(from) {
		l := uniq(from[n])
		what := l[0] + " is"
		if len(l) > 1 {
			what = strings.Join(l[:min(3, len(l))], ", ")
			if len(l) > 3 {
				what += " and " + count(len(l)-3, "other")
			}
			what += " are"
		}
		r.Notes = append(r.Notes, strings.Replace(n, "%s", what, 1))
	}
}

// ---- where the installers are told to download from ----

var (
	npmrcRE = regexp.MustCompile(`(?mi)^\s*(?:@[^:=\s]+:)?registry\s*=\s*"?([^"\s]+)`)
	pipRE   = regexp.MustCompile(`(?mi)^\s*(?:extra[-_])?index[-_]url\s*[=:]\s*(\S+(?:\s+https?://\S+)*)`)
	uvRE    = regexp.MustCompile(`\b(?:registry|url|index-url|default-index|extra-index-url|find-links|git)\s*=\s*\[?\s*"([a-z+]+://[^"]+)"`)
)

const pipIndexes = "PIP_INDEX_URL PIP_EXTRA_INDEX_URL"
const uvIndexes = "UV_INDEX_URL UV_DEFAULT_INDEX UV_INDEX UV_EXTRA_INDEX_URL UV_FIND_LINKS"

// indexes notes where an installer would look for packages: addresses from the
// command line, its settings files and the environment. An installer that has
// done its work keeps no record of that for Python, so this is all there is.
func (s *scanner) indexes(typ string, given []string, re *regexp.Regexp, vars string, files ...string) []string {
	var out []string
	add := func(raw, where string) {
		for _, f := range strings.FieldsFunc(raw, func(r rune) bool { return r == ' ' || r == ',' || r == '\n' || r == '\t' }) {
			if i := strings.Index(f, "=http"); i >= 0 { // uv: name=address
				f = f[i+1:]
			}
			if n := sourceNote(typ, f); strings.HasPrefix(n, "WARNING: ") {
				out = append(out, "WARNING: "+where+" has "+typ+" packages downloaded "+strings.TrimPrefix(n, "WARNING: "))
			}
		}
	}
	for _, g := range given {
		add(g, "its command line")
	}
	for _, v := range strings.Fields(vars) {
		add(s.env.Indexes[v], "the environment variable "+v)
	}
	for _, f := range files {
		b, err := readFile(s.fs, f, maxManifest)
		if err != nil {
			continue
		}
		for _, m := range re.FindAllSubmatch(b, -1) {
			add(string(m[1]), shorten(f, s.env.Home))
		}
	}
	return uniq(out)
}

func (s *scanner) npmIndexes(given []string, cwd string) []string {
	files := []string{path.Join(s.env.Home, ".npmrc"), "/etc/npmrc", "/usr/local/etc/npmrc", "/opt/homebrew/etc/npmrc"}
	for d := cwd; path.IsAbs(d) && d != "/" && !s.aboveHome(d); d = path.Dir(d) {
		files = append(files, path.Join(d, ".npmrc"))
	}
	return s.indexes("npm", given, npmrcRE, "npm_config_registry NPM_CONFIG_REGISTRY", files...)
}

func (s *scanner) uvIndexes(project string, opts ...map[string][]string) []string {
	config := s.env.Config
	if config == "" {
		config = path.Join(s.env.Home, ".config")
	}
	files := []string{path.Join(config, "uv/uv.toml"), "/etc/uv/uv.toml"}
	if project != "" { // uvx ignores these
		for _, f := range []string{"uv.toml", "pyproject.toml", "uv.lock"} {
			files = append(files, path.Join(project, f))
		}
	}
	return s.indexes("pypi", indexOptions(opts...), uvRE, uvIndexes, files...)
}

func (s *scanner) pipIndexes(opts ...map[string][]string) []string {
	config := s.env.Config
	if config == "" {
		config = path.Join(s.env.Home, ".config")
	}
	return s.indexes("pypi", indexOptions(opts...), pipRE, pipIndexes, path.Join(config, "pip/pip.conf"),
		path.Join(s.env.Home, ".pip/pip.conf"), path.Join(s.env.Home, "Library/Application Support/pip/pip.conf"), "/etc/pip.conf", "/Library/Application Support/pip/pip.conf")
}

func indexOptions(opts ...map[string][]string) []string {
	var out []string
	for _, o := range opts {
		for _, f := range []string{"--index", "--default-index", "--index-url", "-i", "--extra-index-url", "--find-links", "-f"} {
			out = append(out, o[f]...)
		}
		for _, a := range o["--pip-args"] {
			f := strings.Fields(strings.ReplaceAll(a, "=", " "))
			for _, w := range f {
				if strings.Contains(w, "://") {
					out = append(out, w)
				}
			}
		}
	}
	return out
}
