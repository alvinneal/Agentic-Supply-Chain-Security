package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/dialog"
	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

// Copies of approved plugins, skills and instruction files. They are kept like
// those of servers, but under the hash of their key in the approvals, as that
// can be a path. No server can have such a name.
func addonDir(key string) string { return "_" + sumOf([]byte(key))[:32] }

// place is the folder of an add-on, or its file if it is only one.
func place(a *sbom.Addon) string { return cmp.Or(a.Folder(), a.Package.Dir) }

// approvedCopy returns the copy of what is approved now, or nil.
func (g *guard) approvedCopy(a *sbom.Approvals, key string) *version {
	l, err := g.versions(addonDir(key))
	if err == nil {
		l, err = signedOnly(l, a)
	}
	if err != nil {
		return nil
	}
	return current(l, a)
}

func (g *guard) showAddonUpdate(w io.Writer, a *sbom.Approvals, s sbom.Status) {
	if s.State != "changed" || s.Addon == nil || len(s.Addon.Folders()) == 0 {
		return
	}
	what := "--file "
	if s.Addon.Folder() != "" {
		what = "--plugin "
	}
	g.showUpdate(w, g.approvedCopy(a, s.Key), s.Addon.Folders(), "", "agentguard diff "+what+dialog.Clean(s.Name))
}

// copyAddons puts the files of newly approved add-ons into the store, and notes
// them in the approvals. The function it returns saves the versions, once the
// approvals are saved. An add-on that cannot be copied is approved all the same.
func (g *guard) copyAddons(a *sbom.Approvals, l []sbom.Status) func(before map[string]*version) error {
	type item struct {
		v     *version
		entry []byte
	}
	var items []item
	var bad []error
	for _, s := range l {
		if s.Addon == nil || len(s.Addon.Folders()) == 0 {
			continue
		}
		p := s.Addon.Package
		v := &version{Label: p.Label(), Main: place(s.Addon), Key: s.Key, Approval: a.Items[s.Key], Release: p.Version, Commit: p.Commit}
		err := os.MkdirAll(g.storeDir(), 0o700)
		if err == nil {
			v.Folders, err = lookAll(s.Addon.Folders(), g.put)
		}
		var b []byte
		if err == nil {
			b, err = g.number(addonDir(s.Key), v)
		}
		if err != nil {
			bad = append(bad, fmt.Errorf("%s: %w", s.Name, err))
			continue
		}
		a.Keep(v.sum)
		items = append(items, item{v, b})
	}
	return func(before map[string]*version) error {
		for _, i := range items {
			if err := g.save(addonDir(i.v.Key), i.v, before[i.v.Key], i.entry); err != nil {
				bad = append(bad, fmt.Errorf("%s: %w", i.v.Approval.Name, err))
			}
		}
		if len(items) > 0 {
			bad = append(bad, g.tidy())
		}
		return errors.Join(bad...)
	}
}

// findCopies returns the versions of the add-on with this name or place.
func (g *guard) findCopies(name string) ([]*version, *sbom.Approvals, error) {
	a, err := dialog.Read(g.approvals())
	if err != nil {
		return nil, nil, err
	}
	at, err := filepath.Abs(name)
	if err != nil {
		return nil, nil, err
	}
	// The file itself can be gone, or be another link now.
	if dir, err := filepath.EvalSymlinks(filepath.Dir(at)); err == nil {
		at = filepath.Join(dir, filepath.Base(at))
	}
	real, _ := filepath.EvalSymlinks(at)
	all, err := g.allVersions()
	if err == nil {
		all, err = signedOnly(all, a)
	}
	if err != nil {
		return nil, nil, err
	}
	var keys, places []string
	for _, v := range all {
		if !strings.HasPrefix(v.Key, "server:") && (v.Approval.Name == name || v.Main == at || v.Main == real) && !slices.Contains(keys, v.Key) {
			keys, places = append(keys, v.Key), append(places, v.Main)
		}
	}
	switch len(keys) {
	case 0:
		return nil, nil, fmt.Errorf("no copy of %s is kept. Copies are made when you approve it in agentguard start", name)
	case 1:
	default:
		return nil, nil, fmt.Errorf("there are several called %s. Give the folder instead: %s", name, strings.Join(places, ", "))
	}
	return slices.DeleteFunc(all, func(v *version) bool { return v.Key != keys[0] }), a, nil
}

func (g *guard) addonCommand(what, name string, rest []string) error {
	number := 0
	if len(rest) > 0 && what != "versions" {
		n, err := strconv.Atoi(rest[0])
		if err != nil || n < 1 {
			return errUsage
		}
		number, rest = n, rest[1:]
	}
	if len(rest) > 0 || name == "" {
		return errUsage
	}
	if what == "rollback" {
		lock, err := g.lockStore()
		if err != nil {
			return err
		}
		defer lock.Close()
	}
	l, a, err := g.findCopies(name)
	if err != nil {
		return err
	}
	if what == "versions" {
		g.listVersions(l, a)
		return nil
	}
	v, err := pick(l, a, name, number)
	if err != nil {
		return err
	}
	// An update can be in another folder.
	rep, err := g.addons()
	if err != nil {
		return err
	}
	var now *sbom.Addon
	for _, s := range a.Compare(rep) {
		if s.Key == v.Key && s.Addon != nil {
			now = s.Addon
		}
	}
	if what == "rollback" {
		return g.rollbackAddon(v, a, now)
	}
	var dirs []sbom.Folder
	for _, c := range v.Folders {
		dirs = append(dirs, c.Folder)
	}
	if now != nil {
		dirs = now.Folders()
	}
	files, err := lookAll(dirs, hashOf)
	if err != nil {
		return err
	}
	changes := since(v, files, "")
	if len(changes) == 0 {
		fmt.Fprintf(g.out, "no file differs from version %d\n", v.Number)
	}
	g.showChanges(g.out, changes, 0, "")
	return nil
}

// rollbackAddon restores the files where they were. now is what is there in its
// place, or nil. If this fails half way, the files do not fit the approval, so
// that the agent does not start.
func (g *guard) rollbackAddon(v *version, a *sbom.Approvals, now *sbom.Addon) error {
	name := v.Approval.Name
	off, err := g.blockedAddons()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(off, func(x blocked) bool { return x.Kind == v.Approval.Kind && x.Name == name }) {
		return fmt.Errorf("%s is stopped: first use agentguard resume --plugin %s", name, name)
	}
	if now == nil && v.Approval.Kind == "plugin" {
		return fmt.Errorf("%s is not installed any more, so the agent would not use it: install it there first", name)
	}
	dirs, err := g.ready(v)
	if err != nil {
		return err
	}
	files, err := lookAll(dirs, hashOf)
	if err != nil {
		return err
	}
	list := func() error { return nil }
	if now != nil && place(now) != v.Main {
		if list, err = g.pointBack(place(now), v); err != nil {
			return err
		}
		if files, err = lookAll(now.Folders(), hashOf); err != nil {
			return err
		}
	}
	err = dialog.Confirm(fmt.Sprintf("Go back to version %d?", v.Number), func(w io.Writer) {
		fmt.Fprintf(w, "%s: version %d, %s, approved %s\n", dialog.Clean(name), v.Number, dialog.Clean(v.Label), v.Approval.Approved.Local().Format("2006-01-02 15:04"))
		fmt.Fprintln(w, "  in "+dialog.Clean(v.Main))
		if changes := compare(files, v); len(changes) == 0 {
			fmt.Fprintln(w, "  its files are still the same")
		} else {
			fmt.Fprintln(w, "This changes:")
			g.showChanges(w, changes, promptLines, "")
		}
		if now != nil && place(now) != v.Main {
			fmt.Fprintf(w, "Claude Code's list of plugins will name this version again, instead of the one in\n  %s\n", dialog.Clean(place(now)))
		} else {
			fmt.Fprintf(w, "Files it replaces or removes are moved to %s\n", dialog.Clean(filepath.Join(g.state, "replaced", addonDir(v.Key))))
		}
	})
	if err != nil {
		return err
	}
	a.Items[v.Key] = v.Approval
	b, err := g.signed(a)
	if err != nil {
		return err
	}
	for _, d := range dirs {
		if err := dropCompiled(d); err != nil {
			return err
		}
	}
	aside, err := g.restore(addonDir(v.Key), v, dirs, b)
	if err == nil {
		err = list()
	}
	if err != nil {
		g.log(name, "rollback failed", err.Error())
		return fmt.Errorf("%w. Try again: until then, agentguard start asks before the agent uses it", err)
	}
	g.log(name, "rolled back", fmt.Sprintf("version %d", v.Number))
	fmt.Fprintf(g.out, "%s is back at version %d. Restart the agent: one that runs goes on with what it has read.\n", dialog.Clean(name), v.Number)
	if aside != "" {
		fmt.Fprintf(g.out, "What it replaced is in %s\n", dialog.Clean(aside))
	}
	if now != nil && len(now.Servers) > 0 {
		fmt.Fprintln(g.out, "note: the next start can ask about its servers again")
	}
	return nil
}

// dropCompiled deletes Python's compiled files. They are not part of a
// fingerprint, and could hold code of the version that is replaced.
func dropCompiled(f sbom.Folder) error {
	if f.File != "" {
		return nil
	}
	root, err := os.OpenRoot(f.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	return fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path.Base(p) != "__pycache__" {
			return nil
		}
		if err := root.RemoveAll(p); err != nil || !d.IsDir() {
			return err
		}
		return fs.SkipDir
	})
}

// pointBack prepares to change Claude Code's list of plugins, so that it uses
// the version in its old folder instead of the one in from. It is an error if
// from is not in the list: only the agent knows then which folder it uses.
func (g *guard) pointBack(from string, v *version) (func() error, error) {
	dir := cmp.Or(g.env.ClaudePlugins, filepath.Join(cmp.Or(g.env.ClaudeDir, filepath.Join(g.env.Home, ".claude")), "plugins"))
	fail := fmt.Errorf("the agent uses it from another folder now, %s, and only the agent can change that: remove it there and install the old version", from)
	file, err := filepath.EvalSymlinks(filepath.Join(dir, "installed_plugins.json"))
	if err != nil {
		return nil, fail
	}
	change := func() ([]byte, fs.FileMode, error) {
		st, err := os.Stat(file)
		if err != nil {
			return nil, 0, err
		}
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, 0, err
		}
		var top struct{ Plugins map[string]json.RawMessage }
		if json.Unmarshal(b, &top) != nil {
			return nil, 0, fail
		}
		found := false
		for _, raw := range top.Plugins {
			var records []json.RawMessage
			if json.Unmarshal(raw, &records) != nil {
				records = []json.RawMessage{raw} // written by older versions
			}
			for _, old := range records {
				var r map[string]json.RawMessage
				var at string
				if json.Unmarshal(old, &r) != nil || json.Unmarshal(r["installPath"], &at) != nil {
					continue
				}
				if real, err := filepath.EvalSymlinks(at); err != nil || real != from {
					continue
				}
				for k, s := range map[string]string{"installPath": v.Main, "version": v.Release, "gitCommitSha": v.Commit} {
					if delete(r, k); s != "" {
						r[k], _ = json.Marshal(s)
					}
				}
				put, err := json.Marshal(r)
				if err != nil {
					return nil, 0, err
				}
				// The rest of the file stays as it is, byte for byte.
				b, found = bytes.Replace(b, old, put, 1), true
			}
		}
		if !found {
			return nil, 0, fail
		}
		return b, st.Mode().Perm(), nil
	}
	if _, _, err := change(); err != nil {
		return nil, err
	}
	return func() error {
		b, mode, err := change() // the agent can have written it meanwhile
		if err != nil {
			return err
		}
		tmp := file + ".agentguard"
		if err := os.WriteFile(tmp, b, mode); err != nil {
			return err
		}
		return os.Rename(tmp, file)
	}, nil
}
