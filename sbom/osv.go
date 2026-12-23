package sbom

import (
	"archive/zip"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Vulnerability is a known problem of listed packages.
type Vulnerability struct {
	ID        string
	Aliases   []string // the same problem in other databases
	Malicious bool     // the package itself is malware
	Possible  bool     // some versions were malware, and it is not known which one will be downloaded
	Planned   bool     // about packages that are not downloaded yet
	Severity  string   // critical, high, medium, low, none or unknown
	Score     float64  // CVSS 3 base score, 0 if there is none
	Summary   string
	Fixed     string   // the first version without it, if there is one
	Packages  []string // Dirs in Report.Packages, or keys in Report.Planned
}

// Checked says what a vulnerability check covered.
type Checked struct {
	Packages int       // looked up
	Planned  int       // looked up, but not downloaded yet
	Newest   time.Time // the last change in the oldest database used
	Gaps     []string  // what could not be checked
}

const maxRecord = 32 << 20

var (
	osvIDRE     = regexp.MustCompile(`^[A-Za-z0-9:_.-]{1,100}$`)
	severityRE  = regexp.MustCompile(`^(critical|high|moderate|medium|low)$`)
	levels      = []string{"critical", "high", "medium", "low", "none", "unknown"}
	osvFileName = map[string]string{"npm": "npm.zip", "pypi": "PyPI.zip", "debian": "Debian.zip", "ubuntu": "Ubuntu.zip", "alpine": "Alpine.zip"}
)

type (
	osvRecord struct {
		ID        string        `json:"id"`
		Modified  time.Time     `json:"modified"`
		Withdrawn string        `json:"withdrawn"`
		Aliases   []string      `json:"aliases"`
		Upstream  []string      `json:"upstream"`
		Summary   string        `json:"summary"`
		Details   string        `json:"details"`
		Severity  []osvSeverity `json:"severity"`
		Affected  []osvAffected `json:"affected"`
		Database  struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
	}
	osvSeverity struct {
		Type, Score string
	}
	osvAffected struct {
		Package  struct{ Ecosystem, Name string } `json:"package"`
		Severity []osvSeverity                    `json:"severity"`
		Ranges   []struct {
			Type   string
			Events []map[string]string
		} `json:"ranges"`
		Versions  []string `json:"versions"`
		Ecosystem struct {
			Urgency string `json:"urgency"`
		} `json:"ecosystem_specific"`
	}
)

// osvKey returns the database file of a package, the name of its ecosystem
// and package there, and the version to compare. A reason means it cannot be
// looked up.
func osvKey(p *Package) (file, ecosystem, name, version, reason string) {
	name, version = p.Name, p.Version
	switch {
	case comparers[p.Type] == nil:
		return "", "", "", "", "" // plugins, skills and so on: OSV does not cover them
	case p.Local:
		return "", "", "", "", "are local code, not published packages"
	case version == "":
		return "", "", "", "", "have no known version"
	}
	switch p.Type {
	case "npm":
		return osvFileName["npm"], "npm", name, version, ""
	case "pypi":
		return osvFileName["pypi"], "PyPI", normPy(name), version, ""
	case "deb", "apk":
		if p.source != "" {
			name = p.source
		}
		if p.sourceVersion != "" {
			version = p.sourceVersion
		}
		release := p.release
		if release != "" {
			switch p.distro {
			case "debian":
				major, _, _ := strings.Cut(release, ".")
				return osvFileName["debian"], "Debian:" + major, name, version, ""
			case "ubuntu":
				if y, m, _ := strings.Cut(release, "."); m == "04" && isDigits(y) && number(y, "0") >= 0 && (y[len(y)-1]-'0')%2 == 0 {
					release += ":LTS"
				}
				return osvFileName["ubuntu"], "Ubuntu:" + release, name, version, ""
			case "alpine":
				if l := strings.SplitN(release, ".", 3); len(l) >= 2 {
					return osvFileName["alpine"], "Alpine:v" + l[0] + "." + l[1], name, version, ""
				}
			}
		}
		return "", "", "", "", "belong to a Linux distribution or release the database is not used for"
	}
	return "", "", "", "", ""
}

// CheckVulnerabilities looks every package up in the OSV databases that open
// returns by file name, such as "npm.zip". It works on local files only.
func (rep *Report) CheckVulnerabilities(open func(name string) (io.ReaderAt, int64, error)) error {
	type wanted struct {
		p       *Package
		version string
		dirs    []string
		planned bool
	}
	byFile := map[string]map[string][]*wanted{} // file -> ecosystem+name
	skipped := map[string]int{}
	counts := map[string]int{}
	early := map[string]int{} // by file, how many are not downloaded yet
	look := func(dir string, p *Package, planned bool) {
		q := *p
		if planned && p.Version == "" {
			q.Version = "?" // not "unknown": handled below
		}
		file, eco, name, _, reason := osvKey(&q)
		version := p.Version
		if q.sourceVersion != "" {
			version = q.sourceVersion
		}
		if file == "" {
			if reason != "" {
				skipped[reason]++
			}
			return
		}
		counts[file]++
		early[file] += btoi(planned)
		if byFile[file] == nil {
			byFile[file] = map[string][]*wanted{}
		}
		key := eco + "\x00" + name
		l := byFile[file][key]
		i := slices.IndexFunc(l, func(w *wanted) bool { return w.version == version && w.planned == planned })
		if i < 0 {
			byFile[file][key] = append(l, &wanted{p, version, []string{dir}, planned})
		} else {
			l[i].dirs = append(l[i].dirs, dir)
		}
	}
	for _, dir := range sortedKeys(rep.Packages) {
		look(dir, rep.Packages[dir], false)
	}
	for _, dir := range sortedKeys(rep.Planned) {
		if rep.Planned[dir].Name != "" {
			look(dir, rep.Planned[dir], true)
		}
	}
	check := &Checked{}
	unresolved, byName, unnamed, unpinned := 0, 0, 0, 0
	for _, r := range rep.Results {
		named := 0
		for _, d := range r.Planned {
			if p := rep.Planned[d]; p.Name == "" {
				unnamed++
			} else {
				named++
				unpinned += btoi(p.Version == "")
			}
		}
		if named > 0 {
			byName++
		} else if !r.Resolved {
			unresolved++
		}
	}
	for _, g := range []struct {
		n    int
		what string
		why  string
	}{
		{byName, "server", "not downloaded yet: only the packages named by their commands were looked up, not what those bring along"},
		{unpinned, "package", "not downloaded yet and without an exact version: looked up as malware only"},
		{unnamed, "package", "not downloaded yet and given as an address or folder, so it cannot be looked up"},
	} {
		if g.n > 0 {
			check.Gaps = append(check.Gaps, count(g.n, g.what)+" "+g.why)
		}
	}
	if unresolved > 0 {
		check.Gaps = append(check.Gaps, count(unresolved, "server")+" not checked: not traced to packages")
	}
	for _, r := range sortedKeys(skipped) {
		check.Gaps = append(check.Gaps, fmt.Sprintf("%s: %s", count(skipped[r], "package"), r))
	}

	found := map[*wanted][]Vulnerability{}
	unreadable := map[*wanted]bool{}
	var mu sync.Mutex
	for _, file := range sortedKeys(byFile) {
		r, size, err := open(file)
		if err != nil {
			check.Gaps = append(check.Gaps, fmt.Sprintf("%s not checked: %s is missing or cannot be read", count(counts[file], "package"), file))
			continue
		}
		wants := byFile[file]
		newest, err := readOSV(r, size, func(rec *osvRecord, v Vulnerability) {
			for i := range rec.Affected {
				a := &rec.Affected[i]
				eco := a.Package.Ecosystem
				name := a.Package.Name
				if eco == "PyPI" {
					name = normPy(name)
				}
				for _, w := range wants[eco+"\x00"+name] {
					v, hit, fixed, ok := v, false, "", true
					if w.planned && w.version == "" {
						// The newest version is likely, but not known. Old
						// weaknesses say nothing about it; malware does.
						hit = v.Malicious
						v.Malicious = hit && a.everyVersion()
						v.Possible = hit && !v.Malicious
					} else {
						hit, fixed, ok = a.affects(w.version, comparers[w.p.Type])
					}
					if !hit && ok {
						continue
					}
					mu.Lock()
					if hit {
						v.Fixed, v.Planned = fixed, w.planned
						v.rate(rec, a)
						found[w] = append(found[w], v)
					} else {
						unreadable[w] = true
					}
					mu.Unlock()
				}
			}
		})
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		check.Packages += counts[file] - early[file]
		check.Planned += early[file]
		if check.Newest.IsZero() || newest.Before(check.Newest) {
			check.Newest = newest
		}
	}
	for w := range unreadable {
		check.Gaps = append(check.Gaps, w.p.Label()+": its version cannot be compared with every known vulnerability")
	}
	check.Gaps = uniq(check.Gaps)

	// One entry per problem, with all the packages it is in.
	merged := map[string]*Vulnerability{}
	for w, l := range found {
		name := w.p.Name
		if w.p.Type == "pypi" {
			name = normPy(name)
		}
		for _, v := range mergeAliases(l) {
			key := fmt.Sprintf("%s\x00%s\x00%s\x00%t %t", v.ID, w.p.Type+name, v.Fixed, v.Planned, v.Possible)
			if merged[key] == nil {
				merged[key] = &v
			}
			merged[key].Packages = append(merged[key].Packages, w.dirs...)
		}
	}
	rep.Vulnerabilities, rep.Checked = nil, check
	for _, k := range sortedKeys(merged) {
		v := merged[k]
		v.Packages = uniq(v.Packages)
		rep.Vulnerabilities = append(rep.Vulnerabilities, *v)
	}
	sort.SliceStable(rep.Vulnerabilities, func(i, j int) bool {
		a, b := rep.Vulnerabilities[i], rep.Vulnerabilities[j]
		if a.Malicious != b.Malicious {
			return a.Malicious
		}
		if a.Possible != b.Possible {
			return a.Possible
		}
		x, y := slices.Index(levels, a.Severity), slices.Index(levels, b.Severity)
		return cmp.Or(cmp.Compare(x, y), cmp.Compare(b.Score, a.Score)) < 0
	})
	return nil
}

// readOSV calls f, from several goroutines, for every valid record. It
// returns the time of the newest change.
func readOSV(r io.ReaderAt, size int64, f func(*osvRecord, Vulnerability)) (time.Time, error) {
	z, err := zip.NewReader(r, size)
	if err != nil {
		return time.Time{}, err
	}
	files := make(chan *zip.File)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var newest time.Time
	var failed error
	records := 0
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			var last time.Time
			var bad error
			n := 0
			for zf := range files {
				rec := &osvRecord{}
				if err := readRecord(zf, rec); err != nil {
					// Skipping a record could hide a vulnerability.
					bad = fmt.Errorf("a record cannot be read: %w", err)
					continue
				}
				n++
				if rec.Modified.After(last) {
					last = rec.Modified
				}
				if rec.Withdrawn != "" || !osvIDRE.MatchString(rec.ID) {
					continue
				}
				v := Vulnerability{ID: rec.ID, Summary: rec.Summary, Malicious: strings.HasPrefix(rec.ID, "MAL-")}
				if v.Summary == "" {
					v.Summary, _, _ = strings.Cut(strings.TrimSpace(rec.Details), "\n")
				}
				if s := []rune(v.Summary); len(s) > 160 {
					v.Summary = string(s[:160]) + "..."
				}
				for _, a := range append(rec.Aliases, rec.Upstream...) {
					if osvIDRE.MatchString(a) {
						v.Aliases = append(v.Aliases, a)
					}
				}
				f(rec, v)
			}
			mu.Lock()
			defer mu.Unlock()
			records += n
			if last.After(newest) {
				newest = last
			}
			if bad != nil {
				failed = bad
			}
		})
	}
	for _, zf := range z.File {
		if strings.HasSuffix(zf.Name, ".json") {
			files <- zf
		}
	}
	close(files)
	wg.Wait()
	if failed == nil && records == 0 {
		failed = errors.New("it holds no OSV records")
	}
	return newest, failed
}

func readRecord(zf *zip.File, rec *osvRecord) error {
	rc, err := zf.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, maxRecord+1))
	if err != nil {
		return err
	}
	if len(b) > maxRecord {
		return errors.New("too large")
	}
	return json.Unmarshal(b, rec)
}

// affects follows the evaluation rules of the OSV format. ok is false if a
// version could not be compared and nothing else decided the question.
func (a *osvAffected) affects(version string, compare comparer) (hit bool, fixed string, ok bool) {
	ok = true
	type event struct {
		kind, version string
	}
	for _, r := range a.Ranges {
		if r.Type == "GIT" {
			continue
		}
		var events []event
		for _, e := range r.Events {
			for k, v := range e {
				events = append(events, event{k, v})
			}
		}
		readable := true
		order := func(x, y string) int {
			if x == "0" || y == "0" { // before every version
				return cmp.Compare(btoi(x != "0"), btoi(y != "0"))
			}
			c, good := compare(x, y)
			readable = readable && good
			return c
		}
		sort.SliceStable(events, func(i, j int) bool {
			if c := order(events[i].version, events[j].version); c != 0 {
				return c < 0
			}
			return events[i].kind == "introduced" && events[j].kind != "introduced"
		})
		in, end := false, ""
		for _, e := range events {
			c := order(version, e.version)
			switch {
			case e.kind == "introduced" && c >= 0:
				in = true
			case (e.kind == "fixed" || e.kind == "limit") && e.version != "*" && c >= 0, e.kind == "last_affected" && c > 0:
				in = false
			case e.kind == "fixed" && in && end == "":
				end = e.version
			}
		}
		switch {
		case !readable:
			ok = false
		case in:
			hit = true
			if fixed == "" {
				fixed = end
			}
		}
	}
	for _, v := range a.Versions {
		if v == version {
			hit = true
			break
		}
		if !hit && compare != nil && len(a.Ranges) == 0 {
			if c, good := compare(v, version); good && c == 0 {
				hit = true
				break
			}
		}
	}
	return hit, fixed, ok || hit
}

// everyVersion reports whether no version, present or future, is unaffected.
func (a *osvAffected) everyVersion() bool {
	for _, r := range a.Ranges {
		start, end := false, false
		for _, e := range r.Events {
			start = start || e["introduced"] == "0"
			end = end || e["fixed"] != "" || e["last_affected"] != "" || e["limit"] != "" && e["limit"] != "*"
		}
		if start && !end && r.Type != "GIT" {
			return true
		}
	}
	return false
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (v *Vulnerability) rate(rec *osvRecord, a *osvAffected) {
	v.Severity = "unknown"
	for _, s := range append(slices.Clone(a.Severity), rec.Severity...) {
		if score, ok := cvss3(s.Score); ok && s.Type == "CVSS_V3" && score >= v.Score {
			v.Score = score
			switch {
			case score >= 9:
				v.Severity = "critical"
			case score >= 7:
				v.Severity = "high"
			case score >= 4:
				v.Severity = "medium"
			case score > 0:
				v.Severity = "low"
			default:
				v.Severity = "none"
			}
		}
	}
	if s := strings.ToLower(rec.Database.Severity); severityRE.MatchString(s) {
		v.Severity = strings.Replace(s, "moderate", "medium", 1)
	}
	if a.Ecosystem.Urgency == "unimportant" { // Debian: no security effect there
		v.Severity = "low"
	}
	if v.Malicious {
		v.Severity = "critical"
	}
}

// mergeAliases joins what different databases say about one problem.
func mergeAliases(l []Vulnerability) []Vulnerability {
	rank := func(id string) int { // the entry to keep
		for i, p := range []string{"MAL-", "GHSA-", "DEBIAN-CVE-", "UBUNTU-CVE-", "ALPINE-CVE-", "CVE-", "PYSEC-"} {
			if strings.HasPrefix(id, p) {
				return i
			}
		}
		return 10
	}
	sort.Slice(l, func(i, j int) bool {
		return cmp.Or(cmp.Compare(rank(l[i].ID), rank(l[j].ID)), strings.Compare(l[i].ID, l[j].ID)) < 0
	})
	var out []Vulnerability
	for _, v := range l {
		names := append([]string{v.ID}, v.Aliases...)
		same := func(o Vulnerability) bool {
			return slices.ContainsFunc(names, func(n string) bool { return n == o.ID || slices.Contains(o.Aliases, n) })
		}
		// A Debian announcement covers several problems; it adds nothing if
		// each of them is listed.
		if rank(v.ID) == 10 && len(v.Aliases) > 0 && !slices.ContainsFunc(v.Aliases, func(n string) bool {
			return !slices.ContainsFunc(out, func(o Vulnerability) bool { return n == o.ID || slices.Contains(o.Aliases, n) })
		}) {
			continue
		}
		i := -1
		if rank(v.ID) < 10 {
			i = slices.IndexFunc(out, same)
		}
		if i < 0 {
			out = append(out, v)
			continue
		}
		o := &out[i]
		o.Aliases = slices.DeleteFunc(uniq(append(o.Aliases, names...)), func(n string) bool { return n == o.ID })
		o.Malicious = o.Malicious || v.Malicious
		o.Possible = (o.Possible || v.Possible) && !o.Malicious
		if o.Severity == "unknown" {
			o.Severity, o.Score = v.Severity, v.Score
		}
		o.Score = max(o.Score, v.Score)
		if o.Fixed == "" {
			o.Fixed = v.Fixed
		}
	}
	return out
}
