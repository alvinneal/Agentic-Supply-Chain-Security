package sbom

import (
	"cmp"
	"regexp"
	"strconv"
	"strings"
)

// Each ecosystem orders versions its own way, and a wrong order means a
// missed vulnerability. A comparison returns false if it cannot read a version.
type comparer func(a, b string) (int, bool)

var comparers = map[string]comparer{"npm": compareSemver, "pypi": comparePython, "deb": compareDebian, "apk": compareAlpine}

// number compares runs of digits of any length.
func number(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

func isDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// ---- npm: semver.org ----

var semverRE = regexp.MustCompile(`^[v=\s]*(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+\S*)?$`)

func compareSemver(a, b string) (int, bool) {
	x, y := semverRE.FindStringSubmatch(strings.TrimSpace(a)), semverRE.FindStringSubmatch(strings.TrimSpace(b))
	if x == nil || y == nil {
		return 0, false
	}
	for i := 1; i <= 3; i++ {
		if c := number(x[i], y[i]); c != 0 {
			return c, true
		}
	}
	if x[4] == "" || y[4] == "" {
		return cmp.Compare(len(y[4]), len(x[4])), true // a prerelease comes first
	}
	p, q := strings.Split(x[4], "."), strings.Split(y[4], ".")
	for i := 0; i < len(p) && i < len(q); i++ {
		dp, dq := isDigits(p[i]), isDigits(q[i])
		c := 0
		switch {
		case dp && dq:
			c = number(p[i], q[i])
		case dp:
			c = -1
		case dq:
			c = 1
		default:
			c = strings.Compare(p[i], q[i])
		}
		if c != 0 {
			return c, true
		}
	}
	return cmp.Compare(len(p), len(q)), true
}

// ---- Python: PEP 440 ----

var pep440RE = regexp.MustCompile(`^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d*))?(?:(?:-(\d+))|(?:[-_.]?(post|rev|r)[-_.]?(\d*)))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)

func comparePython(a, b string) (int, bool) {
	x, y := pep440RE.FindStringSubmatch(strings.ToLower(strings.TrimSpace(a))), pep440RE.FindStringSubmatch(strings.ToLower(strings.TrimSpace(b)))
	if x == nil || y == nil {
		return 0, false
	}
	if c := number(x[1], y[1]); c != 0 {
		return c, true
	}
	p, q := strings.Split(x[2], "."), strings.Split(y[2], ".")
	for i := 0; i < len(p) || i < len(q); i++ {
		if c := number(part(p, i), part(q, i)); c != 0 {
			return c, true
		}
	}
	// 1.0.dev1 < 1.0a1.dev1 < 1.0a1 < 1.0a1.post1 < 1.0rc1 < 1.0 < 1.0.post1
	pre := func(m []string) int {
		switch m[3] {
		case "a", "alpha":
			return 1
		case "b", "beta":
			return 2
		case "":
			if m[8] != "" && m[5] == "" && m[6] == "" {
				return 0 // only .dev
			}
			return 4
		}
		return 3
	}
	post := func(m []string) (int, string) {
		if m[5] != "" || m[6] != "" {
			return 1, m[5] + m[7]
		}
		return 0, ""
	}
	px, nx := post(x)
	py, ny := post(y)
	dev := func(m []string) int {
		if m[8] != "" {
			return 0
		}
		return 1
	}
	if c := cmp.Or(cmp.Compare(pre(x), pre(y)), number(x[4], y[4]), cmp.Compare(px, py), number(nx, ny),
		cmp.Compare(dev(x), dev(y)), number(x[9], y[9])); c != 0 {
		return c, true
	}
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	}
	p, q = split(x[10]), split(y[10])
	for i := 0; i < len(p) && i < len(q); i++ {
		c := strings.Compare(p[i], q[i])
		if dp, dq := isDigits(p[i]), isDigits(q[i]); dp && dq {
			c = number(p[i], q[i])
		} else if dp != dq {
			c = -1
			if dp {
				c = 1
			}
		}
		if c != 0 {
			return c, true
		}
	}
	return cmp.Compare(len(p), len(q)), true
}

func part(l []string, i int) string {
	if i < len(l) {
		return l[i]
	}
	return ""
}

// ---- Debian and Ubuntu: deb-version(7) ----

func compareDebian(a, b string) (int, bool) {
	split := func(v string) (epoch, upstream, revision string) {
		v = strings.TrimSpace(v)
		if e, rest, ok := strings.Cut(v, ":"); ok {
			epoch, v = e, rest
		}
		if i := strings.LastIndex(v, "-"); i >= 0 {
			return epoch, v[:i], v[i+1:]
		}
		return epoch, v, ""
	}
	e1, u1, r1 := split(a)
	e2, u2, r2 := split(b)
	if u1 == "" || u2 == "" || strings.Trim(e1+e2, "0123456789") != "" {
		return 0, false
	}
	return cmp.Or(number(e1, e2), debianPart(u1, u2), debianPart(r1, r2)), true
}

func debianPart(a, b string) int {
	order := func(s string, i int) int {
		switch {
		case i >= len(s) || s[i] >= '0' && s[i] <= '9':
			return 0
		case s[i] == '~':
			return -1
		case s[i] >= 'A' && s[i] <= 'Z', s[i] >= 'a' && s[i] <= 'z':
			return int(s[i])
		}
		return int(s[i]) + 256
	}
	digits := func(s string) int {
		i := 0
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		return i
	}
	for a != "" || b != "" {
		i, j := 0, 0
		for i < len(a) && digits(a[i:]) == 0 || j < len(b) && digits(b[j:]) == 0 {
			if c := cmp.Compare(order(a, i), order(b, j)); c != 0 {
				return c
			}
			i, j = i+1, j+1
		}
		a, b = a[min(i, len(a)):], b[min(j, len(b)):]
		m, n := digits(a), digits(b)
		if c := number(a[:m], b[:n]); c != 0 {
			return c
		}
		a, b = a[m:], b[n:]
	}
	return 0
}

// ---- Alpine: apk-package(5) ----

var (
	apkRE       = regexp.MustCompile(`^(\d+(?:\.\d+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)(?:~[0-9a-f]+)?(?:-r(\d+))?$`)
	apkSuffixRE = regexp.MustCompile(`_([a-z]+)(\d*)`)
	apkOrder    = map[string]int{"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "": 0, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}
)

func compareAlpine(a, b string) (int, bool) {
	x, y := apkRE.FindStringSubmatch(strings.TrimSpace(a)), apkRE.FindStringSubmatch(strings.TrimSpace(b))
	if x == nil || y == nil {
		return 0, false
	}
	p, q := strings.Split(x[1], "."), strings.Split(y[1], ".")
	for i := 0; i < len(p) && i < len(q); i++ {
		c := number(p[i], q[i])
		if i > 0 && (p[i][0] == '0' || q[i][0] == '0') { // like decimals: 1.05 < 1.1
			c = strings.Compare(strings.TrimRight(p[i], "0"), strings.TrimRight(q[i], "0"))
		}
		if c != 0 {
			return c, true
		}
	}
	if c := cmp.Or(cmp.Compare(len(p), len(q)), strings.Compare(x[2], y[2])); c != 0 {
		return c, true
	}
	s, t := apkSuffixRE.FindAllStringSubmatch(x[3], -1), apkSuffixRE.FindAllStringSubmatch(y[3], -1)
	for i := 0; i < len(s) || i < len(t); i++ {
		m, n := []string{"", "", ""}, []string{"", "", ""}
		if i < len(s) {
			m = s[i]
		}
		if i < len(t) {
			n = t[i]
		}
		if c := cmp.Or(cmp.Compare(apkOrder[m[1]], apkOrder[n[1]]), number(m[2], n[2])); c != 0 {
			return c, true
		}
	}
	return cmp.Or(cmp.Compare(btoi(x[4] != ""), btoi(y[4] != "")), number(x[4], y[4])), true // 1.0 < 1.0-r0
}

// ---- CVSS ----

// cvss3 returns the base score of a CVSS 3 vector, from the formula in its
// specification.
func cvss3(vector string) (float64, bool) {
	m := map[string]string{}
	parts := strings.Split(vector, "/")
	if !strings.HasPrefix(parts[0], "CVSS:3") {
		return 0, false
	}
	for _, f := range parts[1:] {
		k, v, _ := strings.Cut(f, ":")
		m[k] = v
	}
	changed := m["S"] == "C"
	weights := map[string]map[string]float64{
		"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44}, "UI": {"N": .85, "R": .62},
		"PR": {"N": .85, "L": .62, "H": .27}, "C": {"H": .56, "L": .22, "N": 0}, "S": {"C": 1, "U": 1},
	}
	weights["I"], weights["A"] = weights["C"], weights["C"]
	if changed {
		weights["PR"] = map[string]float64{"N": .85, "L": .68, "H": .5}
	}
	w := map[string]float64{}
	for k, t := range weights {
		v, ok := t[m[k]]
		if !ok {
			return 0, false
		}
		w[k] = v
	}
	iss := 1 - (1-w["C"])*(1-w["I"])*(1-w["A"])
	impact := 6.42 * iss
	if changed {
		pow := 1.0
		for range 15 {
			pow *= iss - .02
		}
		impact = 7.52*(iss-.029) - 3.25*pow
	}
	if impact <= 0 {
		return 0, true
	}
	score := impact + 8.22*w["AV"]*w["AC"]*w["PR"]*w["UI"]
	if changed {
		score *= 1.08
	}
	// "Roundup" of the specification: up to one decimal, without float noise.
	n, _ := strconv.Atoi(strconv.FormatFloat(min(score, 10)*100000, 'f', 0, 64))
	if n%10000 == 0 {
		return float64(n) / 100000, true
	}
	return float64(n/10000+1) / 10, true
}
