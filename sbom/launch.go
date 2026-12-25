package sbom

import (
	"encoding/hex"
	"errors"
	"io"
	"path"
	"slices"
	"strings"
)

// Launch says how to start exactly the files that were examined, and which
// of them the server has to be able to read.
type Launch struct {
	Argv []string // starts with the interpreter if that is Python
	Cwd  string   // "" to stay in the current folder
	Read []string
	// Folders hold what was checked, for a copy of it. They are empty if it
	// uses Python packages it shares with other programs.
	Folders []Folder
}

// Folder is one folder with files of a server.
type Folder struct {
	Dir  string   `json:"dir"`
	File string   `json:"file,omitempty"` // only this file in it
	Skip []string `json:"skip,omitempty"` // what does not belong to the server
	// Addon leaves out what the fingerprint of an add-on leaves out.
	Addon bool `json:"addon,omitempty"`
}

// Skips reports whether a file or folder in it does not belong to the server.
func (f *Folder) Skips(rel string) bool {
	if f.File != "" {
		return rel != f.File
	}
	if f.Addon {
		return skipAddon(rel)
	}
	return slices.Contains(f.Skip, rel) || path.Base(rel) == pyCompiled && slices.Contains(f.Skip, pyCompiled)
}

const pyCompiled = "__pycache__"

// folders leaves out those that another one holds already.
func folders(l []Folder) []Folder {
	slices.SortStableFunc(l, func(a, b Folder) int { return strings.Compare(a.Dir+"\x00"+a.File, b.Dir+"\x00"+b.File) })
	var out []Folder
	for _, f := range l {
		if !slices.ContainsFunc(out, func(o Folder) bool {
			if o.Dir == f.Dir {
				return o.File == "" || o.File == f.File
			}
			rel, in := strings.CutPrefix(f.Dir, strings.TrimSuffix(o.Dir, "/")+"/")
			if !in || o.File != "" {
				return false
			}
			for p := rel; p != "."; p = path.Dir(p) {
				if o.Skips(p) {
					return false
				}
			}
			return true
		}) {
			out = append(out, f)
		}
	}
	return out
}

// PlanLaunch examines one server and works out how to start it without npx or
// uvx. The report lists the programs involved, such as node, as packages of
// the type "program", so that an approval covers them too.
func PlanLaunch(f FS, env Env, v Server) (*Report, *Launch, error) {
	s := newScanner(f, env)
	rep := &Report{Packages: s.pkgs, Planned: map[string]*Package{}}
	r, t := s.examine(v, map[string]bool{}, rep)
	var parts []Folder
	if !r.Resolved {
		// A compiled program is one file, so its hash says it all.
		p := ""
		if len(t.start) > 0 {
			p, _ = f.EvalSymlinks(t.start[0])
		}
		if p == "" || !s.compiled(p) {
			return nil, nil, errors.New(r.Reason)
		}
		r.Resolved, r.Reason = true, ""
		parts = append(parts, Folder{Dir: path.Dir(p), File: path.Base(p)})
	}
	if t.image != nil {
		return nil, nil, errors.New("it runs in a container, which this sandbox does not cover")
	}
	if len(t.start) == 0 {
		return nil, nil, errors.New("it is not known how to start exactly the files that were checked")
	}
	// It starts exactly the copy that was checked, so others do not matter.
	r.Gaps = slices.DeleteFunc(slices.Clone(r.Gaps), func(g string) bool { return strings.HasSuffix(g, cachedCopies) })
	l := &Launch{Argv: t.start, Cwd: t.dir}
	// uv and pip start a script through sh if its path is long. It is a
	// Python file all the same, so give it to its Python directly.
	if p := l.Argv[0]; t.env != nil && t.env.prefix != "" && s.pythonInShell(p) {
		l.Argv = append([]string{path.Join(path.Dir(p), "python")}, l.Argv...)
	}

	read := map[string]bool{}
	program := func(p string) error {
		real, err := f.EvalSymlinks(p)
		if err != nil {
			return errors.New("a program it needs cannot be read")
		}
		sum, _, err := s.hashFile(real, maxPkgBytes)
		if err != nil {
			return errors.New("a program it needs cannot be read")
		}
		read[real] = true
		if s.pkgs[real] == nil {
			s.pkgs[real] = &Package{Type: "program", Name: real, Dir: real, Fingerprint: hex.EncodeToString(sum)}
			r.Packages = append(r.Packages, real)
		}
		if pythonRE.MatchString(path.Base(real)) { // its standard library
			lib := path.Join(path.Dir(real), "../lib")
			ents, _ := f.ReadDir(lib)
			for _, e := range ents {
				if pyLibRE.MatchString(e.Name()) || strings.HasPrefix(e.Name(), "libpython3") {
					read[path.Join(lib, e.Name())] = true
				}
			}
		}
		return nil
	}
	// The program, and the one its "#!" line names, and so on.
	for p, n := l.Argv[0], 0; p != ""; n++ {
		if n > 4 {
			return nil, nil, errors.New("its start script leads through too many others")
		}
		if err := program(p); err != nil {
			return nil, nil, err
		}
		w := strings.Fields(strings.TrimPrefix(s.shebang(p), "#!"))
		p = ""
		if len(w) > 0 {
			p = w[0]
			if path.Base(p) == "env" {
				if len(w) != 2 {
					return nil, nil, errors.New("the first line of its start script is not supported")
				}
				if p = s.find(w[1], ""); p == "" {
					return nil, nil, errors.New("a program it needs is not on PATH")
				}
				w = w[1:]
			}
			if n == 0 && pythonRE.MatchString(path.Base(p)) {
				l.Argv = slices.Concat([]string{p}, w[1:], l.Argv)
			}
			if b := path.Base(p); b == "sh" || b == "bash" || b == "zsh" || b == "dash" {
				return nil, nil, errors.New("it is started by a shell script, which can start anything")
			}
		}
	}

	own := []string{".git", ".venv", "venv", pyCompiled} // as in skipPackage
	shared := false
	for _, d := range r.Packages {
		p := s.pkgs[d]
		switch {
		case p.Type == "program":
			continue
		case p.Type == "npm":
			read[d] = true
			f := Folder{Dir: d}
			if p.Local {
				f.Skip = own
			}
			if i := strings.Index(d, "/_npx/"); i >= 0 {
				folder, _, _ := strings.Cut(d[i+len("/_npx/"):], "/")
				f = Folder{Dir: d[:i] + "/_npx/" + folder}
				read[f.Dir] = true
			}
			parts = append(parts, f)
		case p.Local && path.Base(d) == "pyproject.toml":
			read[path.Dir(d)] = true
			parts = append(parts, Folder{Dir: path.Dir(d), Skip: own})
		case p.Local && p.codeDir != "" && p.codeDir != d: // Python uses the folder it was installed from
			read[d], read[p.codeDir] = true, true
			parts = append(parts, Folder{Dir: p.codeDir, Skip: own})
		case p.Local && p.codeDir == d: // one script; the files next to it were not checked
			read[d] = true
			parts = append(parts, Folder{Dir: path.Dir(d), File: path.Base(d)})
		default:
			shared = shared || t.env == nil || t.env.prefix == ""
		}
	}
	if t.env != nil {
		if t.env.prefix != "" {
			read[t.env.prefix] = true
			parts = append(parts, Folder{Dir: t.env.prefix, Skip: []string{pyCompiled}})
		}
		for _, site := range t.env.sites {
			read[site] = true
		}
	}
	l.Read = keys(read)
	if !shared {
		l.Folders = folders(parts)
	}
	rep.Results = []Result{r}
	return rep, l, nil
}

// otherRuntimes run code that is in none of the files looked at.
var otherRuntimes = set("node nodejs pypy uv uvx pipx npm npx pnpm yarn bunx docker podman nerdctl kubectl git env sh bash zsh dash ksh fish csh tcsh ruby perl php java lua luajit deno bun osascript pwsh awk gawk tclsh wish rscript r dotnet busybox toybox julia erl elixir guile racket script expect make sudo doas xargs find nice nohup time timeout setsid ssh open xcrun swift go cargo")

func (s *scanner) pythonInShell(p string) bool {
	rc, err := s.fs.Open(p)
	if err != nil {
		return false
	}
	defer rc.Close()
	b, _ := io.ReadAll(io.LimitReader(rc, 64))
	return strings.HasPrefix(string(b), "#!/bin/sh\n'''exec' ")
}

// IsPython reports whether p is called like a Python interpreter.
func IsPython(p string) bool { return pythonRE.MatchString(path.Base(p)) }

// compiled reports whether p is a program for the processor, and none that
// runs what its arguments say: that would go unchecked.
func (s *scanner) compiled(p string) bool {
	if IsPython(p) || otherRuntimes[strings.ToLower(strings.TrimRight(path.Base(p), "0123456789.-"))] {
		return false
	}
	rc, err := s.fs.Open(p)
	if err != nil {
		return false
	}
	defer rc.Close()
	b := make([]byte, 4)
	n, _ := rc.Read(b)
	switch string(b[:n]) {
	case "\x7fELF", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe":
		return true
	}
	return false
}
