package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/dialog"
	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

const (
	promptLines = 40      // changed lines shown before a question
	maxShown    = 4 << 20 // bytes of a file whose lines are compared
)

// change is one file that is not the same. A side without the file is nil.
type change struct {
	path     string // in the folder
	dirs     [2]string
	old, new *entry
	stored   [2]bool // whether that side is in the store or on disk
	main     bool
}

// compare lists what differs between files on disk and a kept version, seen
// as going from the disk to the version.
func compare(now []content, v *version) []change {
	return differ(now, v.Folders, false, v.Main)
}

// since is the same the other way round.
func since(v *version, now []content, main string) []change {
	return differ(v.Folders, now, true, v.Main, main)
}

func differ(a, b []content, stored bool, mains ...string) []change {
	// uvx makes a new folder for every version. So what has no counterpart
	// under the same name is compared in order.
	pairs, rest := [][2]*content{}, []*content{}
	for i := range b {
		rest = append(rest, &b[i])
	}
	var left []*content
	for i := range a {
		if j := slices.IndexFunc(rest, func(c *content) bool { return c.Dir == a[i].Dir && c.File == a[i].File }); j >= 0 {
			pairs = append(pairs, [2]*content{&a[i], rest[j]})
			rest = slices.Delete(rest, j, j+1)
		} else {
			left = append(left, &a[i])
		}
	}
	for i := range max(len(left), len(rest)) {
		p := [2]*content{{}, {}}
		if i < len(left) {
			p[0] = left[i]
		}
		if i < len(rest) {
			p[1] = rest[i]
		}
		pairs = append(pairs, p)
	}
	var out []change
	for _, p := range pairs {
		names := maps.Clone(p[0].Files)
		if names == nil {
			names = map[string]entry{}
		}
		maps.Copy(names, p[1].Files)
		for _, n := range slices.Sorted(maps.Keys(names)) {
			c := change{path: n, dirs: [2]string{p[0].Dir, p[1].Dir}, stored: [2]bool{stored, !stored}}
			if e, ok := p[0].Files[n]; ok {
				c.old = &e
			}
			if e, ok := p[1].Files[n]; ok {
				c.new = &e
			}
			if c.old != nil && c.new != nil && *c.old == *c.new {
				continue
			}
			for _, m := range mains {
				c.main = c.main || inMain(m, p[0].Dir, n) || inMain(m, p[1].Dir, n)
			}
			out = append(out, c)
		}
	}
	slices.SortStableFunc(out, func(x, y change) int { // the server itself before its dependencies
		switch {
		case x.main == y.main:
			return 0
		case x.main:
			return -1
		}
		return 1
	})
	return out
}

func inMain(main, dir, rel string) bool {
	return main != "" && strings.HasPrefix(path.Join(dir, rel), main+"/")
}

// text reads one side of a change. The reason is set if it cannot be shown.
func (g *guard) text(c *change, side int, e *entry) ([]string, string) {
	if e == nil {
		return nil, ""
	}
	if e.Hash == "" {
		return []string{"link to " + e.Link}, ""
	}
	base := path.Base(c.path)
	if strings.HasPrefix(base, ".env") || slices.Contains([]string{".npmrc", ".netrc", ".pypirc"}, base) || slices.Contains([]string{".pem", ".key"}, path.Ext(base)) {
		return nil, "not shown, because it can hold passwords"
	}
	var f *os.File
	var err error
	if c.stored[side] {
		f, err = os.Open(filepath.Join(g.storeDir(), e.Hash))
	} else {
		var root *os.Root
		if root, err = os.OpenRoot(c.dirs[side]); err == nil {
			defer root.Close()
			f, err = openIn(root, c.path)
		}
	}
	if err != nil {
		return nil, "it cannot be read"
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxShown+1))
	switch {
	case err != nil:
		return nil, "it cannot be read"
	case len(b) > maxShown:
		return nil, "too large to show"
	case bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b):
		return nil, "not text"
	case len(b) == 0:
		return nil, ""
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n"), ""
}

// showUpdate shows what an update changed, before it is approved.
func (g *guard) showUpdate(w io.Writer, before *version, l *sbom.Launch, main string) {
	if before == nil {
		fmt.Fprintln(w, "  no copy of the approved version is kept, so the changed lines cannot be shown")
		return
	}
	now, err := lookAll(l.Folders, hashOf)
	if err != nil || len(now) == 0 {
		fmt.Fprintln(w, "  the changed lines cannot be shown")
		return
	}
	fmt.Fprintf(w, "Changed since version %d:\n", before.Number)
	g.showChanges(w, since(before, now, main), promptLines, "; all: agentguard diff NAME -- COMMAND")
}

func (g *guard) diff(name string, number int, argv []string) error {
	l, a, err := g.kept(name)
	if err != nil {
		return err
	}
	v, err := pick(l, a, name, number)
	if err != nil {
		return err
	}
	var dirs []sbom.Folder
	main := v.Main
	if argv != nil {
		rep, plan, err := g.plan(name, argv)
		if err != nil {
			return err
		}
		if dirs = plan.Folders; len(dirs) == 0 {
			return errors.New("it uses Python packages that it shares with other programs")
		}
		if r := rep.Results[0].Roots; len(r) > 0 {
			main = r[0]
		}
	} else {
		for _, c := range v.Folders {
			dirs = append(dirs, c.Folder)
		}
	}
	now, err := lookAll(dirs, hashOf)
	if err != nil {
		return err
	}
	changes := since(v, now, main)
	if len(changes) == 0 {
		fmt.Fprintf(g.out, "no file differs from version %d\n", v.Number)
		if argv == nil {
			fmt.Fprintln(g.out, "(an update can be in another folder: add -- COMMAND ARGS... to compare what that would start)")
		}
		return nil
	}
	g.showChanges(g.out, changes, 0, "")
	return nil
}

// showChanges writes the changed lines, at most most of them (0: all). It
// always says if there is more, because an attacker can put harmless changes
// first.
func (g *guard) showChanges(w io.Writer, l []change, most int, hint string) {
	n := 0
	for i, c := range l {
		if most > 0 && n >= most {
			fmt.Fprintf(w, "  ... AND %d MORE FILES%s\n", len(l)-i, hint)
			return
		}
		what := "changed"
		switch {
		case c.old == nil:
			what = "new"
		case c.new == nil:
			what = "removed"
		case c.old.Hash == c.new.Hash && c.old.Link == c.new.Link:
			what = fmt.Sprintf("permissions %o, before %o", c.new.Mode, c.old.Mode)
		}
		fmt.Fprintf(w, "  %s (%s)\n", dialog.Clean(c.path), what)
		n++
		a, whyA := g.text(&c, 0, c.old)
		b, whyB := g.text(&c, 1, c.new)
		if whyA+whyB != "" {
			why := whyB
			if why == "" {
				why = whyA
			}
			fmt.Fprintln(w, "      "+why)
			continue
		}
		edits := lineDiff(a, b)
		for j, e := range edits {
			if most > 0 && n >= most {
				fmt.Fprintf(w, "      ... AND %d MORE LINES in this file%s\n", len(edits)-j, hint)
				break
			}
			fmt.Fprintf(w, "%6d %c %s\n", e.line, e.op, cut(edits, j))
			n++
		}
	}
}

// cut shortens a long line to the part around the first difference to its
// counterpart, so that a change in a minified file can be seen.
func cut(l []edit, i int) string {
	const width = 200
	s := []rune(strings.ReplaceAll(l[i].text, "\t", "    "))
	if len(s) <= width {
		return dialog.Clean(string(s))
	}
	// The n-th removed line of a block belongs to the n-th added one.
	start := i
	for start > 0 && l[start-1].block == l[i].block {
		start--
	}
	var same [2][]int
	at := 0
	for j := start; j < len(l) && l[j].block == l[i].block; j++ {
		k := 0
		if l[j].op == '+' {
			k = 1
		}
		if j == i {
			at = len(same[k])
		}
		same[k] = append(same[k], j)
	}
	other := same[1]
	if l[i].op == '+' {
		other = same[0]
	}
	from := 0
	if at < len(other) {
		o := []rune(strings.ReplaceAll(l[other[at]].text, "\t", "    "))
		for from < len(s) && from < len(o) && s[from] == o[from] {
			from++
		}
		from = min(max(from-40, 0), len(s)-width)
	}
	out := dialog.Clean(string(s[from : from+width]))
	if from > 0 {
		out = "... " + out
	}
	return fmt.Sprintf("%s ... (%d CHARACTERS IN ALL)", out, len(s))
}

type edit struct {
	op    byte // '-' or '+'
	line  int  // number in its own file
	text  string
	block int // edits with nothing unchanged between them share it
}

// lineDiff finds a shortest way from a to b (Myers 1986). If that takes too
// long it gives a longer one, but always a complete one.
func lineDiff(a, b []string) []edit {
	const most = 1500
	head := 0
	for head < len(a) && head < len(b) && a[head] == b[head] {
		head++
	}
	a, b = a[head:], b[head:]
	for len(a) > 0 && len(b) > 0 && a[len(a)-1] == b[len(b)-1] {
		a, b = a[:len(a)-1], b[:len(b)-1]
	}
	keepA, keepB := make([]bool, len(a)), make([]bool, len(b)) // unchanged lines
	limit := min(len(a)+len(b), most)
	far := make([]int32, 2*limit+3) // on diagonal k: how far in a
	at := func(k int) int { return k + limit + 1 }
	var trace [][]int32
search:
	for d := 0; d <= limit; d++ {
		trace = append(trace, slices.Clone(far[at(-d-1):at(d+1)+1]))
		for k := -d; k <= d; k += 2 {
			x := far[at(k-1)] + 1
			if k == -d || k != d && far[at(k-1)] < far[at(k+1)] {
				x = far[at(k+1)]
			}
			for int(x) < len(a) && int(x)-k < len(b) && a[x] == b[int(x)-k] {
				x++
			}
			far[at(k)] = x
			if int(x) < len(a) || int(x)-k < len(b) {
				continue
			}
			for i, j := len(a), len(b); d >= 0; d-- { // walk back
				old := func(k int) int { return int(trace[d][k+d+1]) }
				k := i - j
				from := k - 1
				if k == -d || k != d && old(k-1) < old(k+1) {
					from = k + 1
				}
				pi := old(from)
				if d == 0 {
					pi, from = 0, 0
				}
				for i > pi && j > pi-from && i > 0 && j > 0 {
					i, j = i-1, j-1
					keepA[i], keepB[j] = true, true
				}
				i, j = pi, pi-from
			}
			break search
		}
	}
	var out []edit
	block := 0
	for i, j := 0, 0; i < len(a) || j < len(b); {
		for ; i < len(a) && !keepA[i]; i++ {
			out = append(out, edit{'-', head + i + 1, a[i], block})
		}
		for ; j < len(b) && !keepB[j]; j++ {
			out = append(out, edit{'+', head + j + 1, b[j], block})
		}
		for ; i < len(a) && j < len(b) && keepA[i] && keepB[j]; i, j = i+1, j+1 {
			block++
		}
	}
	return out
}
