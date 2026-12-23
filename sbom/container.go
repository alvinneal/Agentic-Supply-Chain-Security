package sbom

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// containerRun is what a "docker run" command line starts.
type containerRun struct {
	ref     string
	entry   *string
	cmd     []string
	workdir string
	mounts  bool
}

var (
	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	refRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`)
	// Every other option of "docker run" takes a value.
	runBool = set("--rm --init --privileged --interactive --tty --detach --read-only --no-healthcheck --oom-kill-disable --publish-all --sig-proxy --disable-content-trust --quiet --use-api-socket --replace --no-hosts --rmi --tls-verify --http-proxy")
)

func container(tool string, args []string) (target, error) {
	if len(args) > 0 && args[0] == "container" {
		args = args[1:]
	}
	if len(args) == 0 || args[0] != "run" {
		return target{}, errors.New(tool + " " + first(args) + " is not supported yet")
	}
	args = args[1:]
	c := &containerRun{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			continue
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			c.ref, c.cmd = a, args[i+1:]
			break
		}
		flag, val, has := strings.Cut(a, "=")
		if !strings.HasPrefix(a, "--") { // short options can be joined: -it, -eA=b
			flag, val, has = "", "", true
			for j := 1; j < len(a); j++ {
				if !strings.ContainsRune("itdPq", rune(a[j])) {
					flag, val, has = "-"+a[j:j+1], strings.TrimPrefix(a[j+1:], "="), j+1 < len(a)
					break
				}
			}
		} else if runBool[flag] {
			has = true
		}
		if !has {
			if i++; i < len(args) {
				val = args[i]
			}
		}
		switch flag {
		case "--entrypoint":
			c.entry = &val
		case "-w", "--workdir":
			c.workdir = val
		case "-v", "--volume", "--mount", "--volumes-from":
			c.mounts = true
		}
	}
	if !refRE.MatchString(c.ref) {
		return target{}, errors.New("no image on the " + tool + " command line")
	}
	return target{image: c}, nil
}

// splitRef splits "host/name:tag@digest" and fills in Docker's defaults.
func splitRef(ref string) (repo, tag, digest string) {
	repo, digest, _ = strings.Cut(ref, "@")
	if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
		repo, tag = repo[:i], repo[i+1:]
	}
	host, rest, ok := strings.Cut(repo, "/")
	switch {
	case !ok:
		repo = "docker.io/library/" + repo
	case !strings.ContainsAny(host, ".:") && host != "localhost":
		repo = "docker.io/" + repo
	case host == "index.docker.io":
		repo = "docker.io/" + rest
	}
	if tag == "" && digest == "" {
		tag = "latest"
	}
	return repo, tag, digest
}

func (img *Image) is(ref string) bool {
	if len(ref) >= 12 && strings.HasPrefix(img.ID, strings.TrimPrefix(ref, "sha256:")) {
		return true
	}
	repo, tag, digest := splitRef(ref)
	if digest != "" { // a tag says nothing about the digest
		for _, d := range img.digests {
			if d == digest {
				return true
			}
		}
		return false
	}
	for _, t := range img.Tags {
		if r, g, _ := splitRef(t); r == repo && g == tag {
			return true
		}
	}
	return false
}

// Server returns the server the image starts by default.
func (img *Image) Server() Server {
	name := "sha256:" + img.ID
	if len(img.Tags) > 0 {
		name = img.Tags[0]
	}
	return Server{ID: name, Name: name, Command: "docker", Args: []string{"run", name}}
}

// container lists what is in the image a server runs in.
func (s *scanner) container(r *Result, c *containerRun, declared map[string]bool) {
	repo, tag, digest := splitRef(c.ref)
	p := &Package{Type: "oci", Name: repo, Version: tag, Dir: "image:" + c.ref}
	if digestRE.MatchString(digest) {
		p.Version = digest
	} else {
		r.Notes = append(r.Notes, "the image is not pinned by digest, so the same tag can give other contents later")
	}
	s.pkgs[p.Dir] = p
	declared[p.Dir] = true
	r.Roots, r.Packages = []string{p.Dir}, []string{p.Dir}
	if c.mounts {
		r.Gaps = append(r.Gaps, "folders are mounted into the container; code in them is not listed")
	}
	var img *Image
	for _, x := range s.images {
		if x.is(c.ref) {
			img = x
			break
		}
	}
	if img == nil {
		r.Gaps = append(r.Gaps, "the image was not examined. To list its contents: docker save -o image.tar "+c.ref+", then add --image image.tar")
		return
	}
	p.ImageID = img.ID
	r.Gaps = append(r.Gaps, img.gaps...)

	sub := img.scanner()
	entry, cmd := img.entry, img.cmd
	if c.entry != nil {
		entry, cmd = nil, nil
		if *c.entry != "" {
			entry = []string{*c.entry}
		}
	}
	if len(c.cmd) > 0 {
		cmd = c.cmd
	}
	line := unwrap(append(append([]string{}, entry...), cmd...))
	v := Server{Cwd: img.workdir}
	if c.workdir != "" {
		v.Cwd = c.workdir
	}
	if v.Cwd == "" {
		v.Cwd = "/"
	}
	if len(line) > 0 {
		v.Command, v.Args = line[0], line[1:]
	}
	in := Result{}
	t, err := sub.trace(v)
	switch {
	case err != nil:
		in.Gaps = append(in.Gaps, "what the container starts could not be traced: "+err.Error())
	case t.image != nil:
		in.Gaps = append(in.Gaps, "it starts another container, which is not listed")
	default:
		in.Roots, in.Gaps, in.Notes = t.roots, t.gaps, t.notes
	}
	started := len(in.Roots)
	all, gaps, notes := sub.contents()
	in.Gaps, in.Notes = append(in.Gaps, gaps...), append(in.Notes, notes...)
	in.Roots = append(in.Roots, all...)
	inner := map[string]bool{}
	sub.closure(&in, inner)

	// Give the packages paths that are distinct from this machine's.
	name := func(d string) string { return "image:" + img.ID[:12] + ":" + d }
	names := func(l []string) []string {
		out := make([]string, len(l))
		for i, d := range l {
			out[i] = name(d)
		}
		return out
	}
	for _, d := range in.Packages {
		q := *sub.pkgs[d]
		q.Dir, q.Deps = name(d), names(q.Deps)
		s.pkgs[q.Dir] = &q
		if inner[d] {
			declared[q.Dir] = true
		}
	}
	r.Roots = append(r.Roots, names(in.Roots[:started])...)
	r.Packages = append(r.Packages, names(in.Packages)...)
	p.Deps = names(uniq(in.Roots))
	r.Gaps = uniq(append(r.Gaps, in.Gaps...))
	r.Notes = uniq(append(r.Notes, in.Notes...))
}

// unwrap drops programs that only start the rest of the command line.
func unwrap(l []string) []string {
	for len(l) > 1 {
		switch path.Base(l[0]) {
		case "docker-entrypoint.sh", "tini", "dumb-init", "docker-init", "catatonit":
			l = l[1:]
			for len(l) > 1 && strings.HasPrefix(l[0], "-") {
				l = l[1:]
			}
		default:
			return l
		}
	}
	return l
}

func (img *Image) scanner() *scanner {
	if img.sub == nil {
		home := img.env["HOME"]
		if home == "" {
			home = "/root"
		}
		img.sub = newScanner(img, Env{Home: home, Path: img.env["PATH"]})
	}
	return img.sub
}

// contents finds every package in the image: npm, Python and the system's.
func (s *scanner) contents() (dirs, gaps, notes []string) {
	var walk func(d string)
	walk = func(d string) {
		ents, err := s.fs.ReadDir(d)
		if err != nil {
			return
		}
		for _, e := range ents {
			p := path.Join(d, e.Name())
			switch {
			case !e.IsDir():
			case e.Name() == "node_modules":
				c, g := s.children(d)
				dirs, gaps = append(dirs, c...), append(gaps, g...)
			case e.Name() == "site-packages" || e.Name() == "dist-packages":
				env := s.pyEnv(true, []string{p})
				dirs = append(dirs, env.all()...)
				s.checkLoose(env)
				gaps, notes = append(gaps, env.gaps...), append(notes, env.notes...)
			default:
				walk(p)
			}
		}
	}
	walk("/")
	sys, g := s.system()
	return uniq(append(dirs, sys...)), append(gaps, g...), notes
}

// system lists the packages of the Linux distribution in the image.
func (s *scanner) system() (dirs, gaps []string) {
	b, err := readFile(s.fs, "/etc/os-release", 1<<16)
	if err != nil {
		b, _ = readFile(s.fs, "/usr/lib/os-release", 1<<16)
	}
	osr := map[string]string{}
	for l := range strings.Lines(string(b)) {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		osr[k] = strings.Trim(v, `"'`)
	}
	add := func(typ, file, name, version, arch, source, sourceVersion string) {
		if name == "" || version == "" {
			return
		}
		p := &Package{Type: typ, Name: name, Version: version, Dir: file + "#" + name + ":" + arch, distro: osr["ID"], release: osr["VERSION_ID"], source: source, sourceVersion: sourceVersion}
		q := url.Values{}
		if arch != "" {
			q.Set("arch", arch)
		}
		if osr["ID"] != "" && osr["VERSION_ID"] != "" {
			q.Set("distro", osr["ID"]+"-"+osr["VERSION_ID"])
		}
		p.qualifiers = q.Encode()
		s.pkgs[p.Dir] = p
		dirs = append(dirs, p.Dir)
	}
	dpkg := func(file string) {
		b, err := readFile(s.fs, file, maxLockfile)
		if err != nil {
			gaps = append(gaps, "a list of system packages cannot be read")
			return
		}
		for _, para := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n\n") {
			h := headers([]byte(strings.TrimLeft(para, "\n")))
			get := func(k string) string { return strings.Join(h[k], "") }
			if st := get("status"); st == "" || strings.HasSuffix(st, " installed") {
				// "Source: glibc (2.41-12)", without what equals the package's own
				source, version, _ := strings.Cut(get("source"), " ")
				add("deb", file, get("package"), get("version"), get("architecture"), source, strings.Trim(version, "() "))
			}
		}
	}
	found := false
	if _, err := s.fs.Stat("/var/lib/dpkg/status"); err == nil {
		found = true
		dpkg("/var/lib/dpkg/status")
	}
	if ents, err := s.fs.ReadDir("/var/lib/dpkg/status.d"); err == nil { // distroless
		found = true
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".md5sums") {
				dpkg("/var/lib/dpkg/status.d/" + e.Name())
			}
		}
	}
	for _, file := range []string{"/lib/apk/db/installed", "/usr/lib/apk/db/installed"} {
		if r, err := s.fs.EvalSymlinks(file); err != nil || r != file {
			continue
		}
		found = true
		b, err := readFile(s.fs, file, maxLockfile)
		if err != nil {
			gaps = append(gaps, "a list of system packages cannot be read")
		}
		for _, para := range strings.Split(string(b), "\n\n") {
			f := map[string]string{} // here "P:" and "p:" differ
			for l := range strings.Lines(para) {
				if k, v, ok := strings.Cut(strings.TrimSpace(l), ":"); ok && len(k) == 1 {
					f[k] = v
				}
			}
			add("apk", file, f["P"], f["V"], f["A"], f["o"], "")
		}
	}
	for _, d := range []string{"/var/lib/rpm", "/usr/lib/sysimage/rpm"} {
		if s.isDir(d) {
			found = true
			gaps = append(gaps, "it is built from RPM packages, which are not supported yet")
			break
		}
	}
	if !found {
		gaps = append(gaps, "no list of system packages was found in the image")
	}
	return dirs, gaps
}

func ociPURL(p *Package) string {
	if !digestRE.MatchString(p.Version) {
		return "" // without a digest it does not name one image
	}
	return fmt.Sprintf("pkg:oci/%s@%s?repository_url=%s", strings.ToLower(path.Base(p.Name)), url.PathEscape(p.Version), url.QueryEscape(p.Name))
}
