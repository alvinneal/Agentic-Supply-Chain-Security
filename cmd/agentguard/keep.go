package main

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/dialog"
	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

const (
	maxVersions = 5 // kept of each server
	maxFiles    = 100_000
)

var maxBytes int64 = 1 << 30 // of one version; a test lowers it

// version is what a server consisted of when it was approved. The contents of
// its files are in the store, each under its own SHA-256.
type version struct {
	Number   int               `json:"number"`
	Label    string            `json:"label"`
	Main     string            `json:"main"` // folder of its main package
	Key      string            `json:"key"`  // in the approvals
	Approval *sbom.Approval    `json:"approval"`
	Folders  []content         `json:"folders"`
	Programs map[string]string `json:"programs"`          // others it needs, such as node, with their hash
	Release  string            `json:"release,omitempty"` // of a plugin, as the agent recorded it
	Commit   string            `json:"commit,omitempty"`
	sum      string            // SHA-256 of all this as it is in its file
}

type content struct {
	sbom.Folder
	Files map[string]entry `json:"files"`
}

type entry struct {
	Hash string      `json:"hash,omitempty"`
	Mode fs.FileMode `json:"mode,omitempty"`
	Link string      `json:"link,omitempty"` // where a symbolic link leads
}

func (g *guard) storeDir() string            { return filepath.Join(g.state, "store") }
func (g *guard) versionDir(n string) string  { return filepath.Join(g.state, "versions", n) }
func (g *guard) stopFile(name string) string { return filepath.Join(g.config, "stopped", name) }

// lock is released when the file is closed or this program ends.
func (g *guard) lock(name string, how int) (*os.File, error) {
	file := filepath.Join(g.state, "locks", name)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for err = syscall.EINTR; err == syscall.EINTR; {
		err = syscall.Flock(int(f.Fd()), how)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// lockAlone waits until nobody else holds the lock, but not for ever.
func (g *guard) lockAlone(name string) (*os.File, error) {
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		f, err := g.lock(name, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil || err != syscall.EWOULDBLOCK || time.Now().After(end) {
			return f, err
		}
	}
}

func (g *guard) lockStore() (*os.File, error) {
	f, err := g.lockAlone("_store")
	if err != nil {
		err = fmt.Errorf("another agentguard is at work: try again when it is done (%w)", err)
	}
	return f, err
}

// look lists what is in a folder now. It gives the contents of every file to
// keep, which returns their hash.
func look(f sbom.Folder, keep func(io.Reader) (string, error)) (content, error) {
	c := content{f, map[string]entry{}}
	root, err := os.OpenRoot(f.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	defer root.Close()
	left := maxBytes
	return c, fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if p != "." && f.Skips(p) {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if err != nil || d.IsDir() {
			return err
		}
		if len(c.Files) == maxFiles {
			return fmt.Errorf("it has more than %d files", maxFiles)
		}
		if d.Type() == fs.ModeSymlink {
			to, err := root.Readlink(p)
			c.Files[p] = entry{Link: to}
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a normal file", filepath.Join(f.Dir, p))
		}
		r, err := openIn(root, p)
		if err != nil {
			return err
		}
		defer r.Close()
		st, err := r.Stat()
		if err != nil {
			return err
		}
		n := &io.LimitedReader{R: r, N: left + 1}
		hash, err := keep(n)
		if left = n.N - 1; err == nil && left < 0 {
			err = fmt.Errorf("it is larger than %d MB", maxBytes>>20)
		}
		c.Files[p] = entry{Hash: hash, Mode: st.Mode().Perm()}
		return err
	})
}

// openIn opens a normal file, and neither waits for a pipe nor follows a link
// that someone puts there instead.
func openIn(root *os.Root, p string) (*os.File, error) {
	f, err := root.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s is not a normal file", p)
	}
	return f, nil
}

func lookAll(l []sbom.Folder, keep func(io.Reader) (string, error)) ([]content, error) {
	var out []content
	for _, f := range l {
		c, err := look(f, keep)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func hashOf(r io.Reader) (string, error) {
	h := sha256.New()
	_, err := io.Copy(h, r)
	return hex.EncodeToString(h.Sum(nil)), err
}

// put adds a file to the store.
func (g *guard) put(r io.Reader) (string, error) {
	f, err := os.CreateTemp(g.storeDir(), ".new-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name()) // nothing is left of it after the rename
	hash, err := hashOf(io.TeeReader(r, f))
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), filepath.Join(g.storeDir(), hash))
	}
	return hash, err
}

// copyFiles puts everything a server consists of into the store.
func (g *guard) copyFiles(l *sbom.Launch) ([]content, error) {
	if len(l.Folders) == 0 {
		return nil, errors.New("it uses Python packages that it shares with other programs")
	}
	if err := os.MkdirAll(g.storeDir(), 0o700); err != nil {
		return nil, err
	}
	return lookAll(l.Folders, g.put)
}

// versions returns what is kept of a server, oldest first.
func (g *guard) versions(name string) ([]*version, error) {
	files, err := os.ReadDir(g.versionDir(name))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var out []*version
	for _, e := range files {
		f := filepath.Join(g.versionDir(name), e.Name())
		if filepath.Ext(f) != ".json" {
			continue
		}
		b, err := os.ReadFile(f)
		v := &version{}
		if err == nil {
			err = json.Unmarshal(b, v)
		}
		if err != nil || v.Approval == nil || filepath.Base(f) != fmt.Sprintf("%d.json", v.Number) {
			return nil, fmt.Errorf("the list of a kept version is damaged: %s", f)
		}
		v.sum = sumOf(b)
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b *version) int { return a.Number - b.Number })
	return out, nil
}

func sumOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// allVersions returns what is kept of all servers.
func (g *guard) allVersions() ([]*version, error) {
	names, err := os.ReadDir(filepath.Dir(g.versionDir("x")))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var out []*version
	for _, n := range names {
		l, err := g.versions(n.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, l...)
	}
	return out, nil
}

// signedOnly leaves out versions that the signature of the approvals does not
// cover, if there has to be one: somebody else can have changed them.
func signedOnly(l []*version, a *sbom.Approvals) ([]*version, error) {
	key, err := dialog.TrustedKey()
	if err != nil || key == nil {
		return l, err
	}
	return slices.DeleteFunc(l, func(v *version) bool { return !slices.Contains(a.Kept, v.sum) }), nil
}

func same(a, b any) bool {
	x, err := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err == nil && err2 == nil && bytes.Equal(x, y)
}

// current finds the version that an approval is about.
func current(l []*version, a *sbom.Approvals) *version {
	for _, v := range l {
		if now := a.Items[v.Key]; now != nil && same(now, v.Approval) {
			return v
		}
	}
	return nil
}

// number gives a version its number, and returns what will be in its file.
// The caller holds the lock of the store since before the files were copied.
func (g *guard) number(name string, v *version) ([]byte, error) {
	l, err := g.versions(name)
	if err != nil {
		return nil, err
	}
	v.Number = 1
	if len(l) > 0 {
		v.Number = l[len(l)-1].Number + 1
	}
	for _, o := range l {
		if same(o.Folders, v.Folders) {
			v.Number = o.Number
		}
	}
	b, err := json.Marshal(v)
	v.sum = sumOf(b)
	return b, err
}

// save keeps a version whose files are in the store, and drops old ones. When
// all are saved, tidy has to follow.
func (g *guard) save(name string, v, before *version, b []byte) error {
	dir := g.versionDir(name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	file := func(n int) string { return filepath.Join(dir, fmt.Sprintf("%d.json", n)) }
	if err := os.WriteFile(file(v.Number)+".new", b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(file(v.Number)+".new", file(v.Number)); err != nil {
		return err
	}
	l, err := g.versions(name)
	if err != nil {
		return err
	}
	extra := len(l) - maxVersions
	for _, o := range l {
		// Keep the one in use until now, even if it is the oldest.
		if extra > 0 && o.Number != v.Number && (before == nil || o.Number != before.Number) {
			if err := os.Remove(file(o.Number)); err != nil {
				return err
			}
			extra--
		}
	}
	return nil
}

// tidy deletes files from the store that no version has.
func (g *guard) tidy() error {
	used := map[string]bool{}
	l, err := g.allVersions()
	if err != nil {
		return err
	}
	for _, v := range l {
		for _, c := range v.Folders {
			for _, e := range c.Files {
				used[e.Hash] = true
			}
		}
	}
	files, err := os.ReadDir(g.storeDir())
	if err != nil {
		return err
	}
	for _, f := range files {
		if !used[f.Name()] {
			if err := os.Remove(filepath.Join(g.storeDir(), f.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g *guard) listVersions(l []*version, a *sbom.Approvals) {
	now := current(l, a)
	for _, v := range l {
		n, mark := 0, ""
		for _, c := range v.Folders {
			n += len(c.Files)
		}
		if v == now {
			mark = "  <- approved now"
		}
		fmt.Fprintf(g.out, "%4d  %s  %s, %d files%s\n", v.Number, v.Approval.Approved.Local().Format("2006-01-02 15:04"), dialog.Clean(v.Label), n, mark)
	}
}

func (g *guard) kept(name string) ([]*version, *sbom.Approvals, error) {
	a, err := dialog.Read(g.approvals())
	if err != nil {
		return nil, nil, err
	}
	l, err := g.versions(name)
	if err == nil {
		l, err = signedOnly(l, a)
	}
	if err == nil && len(l) == 0 {
		err = fmt.Errorf("no version of %s is kept", name)
	}
	return l, a, err
}

// pick finds a version by number; 0 is the one approved now.
func pick(l []*version, a *sbom.Approvals, name string, number int) (*version, error) {
	if number == 0 {
		if v := current(l, a); v != nil {
			return v, nil
		}
		return nil, fmt.Errorf("the version approved now is not kept: choose one from agentguard versions %s", name)
	}
	for _, v := range l {
		if v.Number == number {
			return v, nil
		}
	}
	return nil, fmt.Errorf("version %d is not kept: see agentguard versions %s", number, name)
}

// ---- rollback ----

// checkPlace makes sure that a folder can be restored where it was.
func (g *guard) checkPlace(f sbom.Folder) error {
	home, err := filepath.EvalSymlinks(g.env.Home)
	if err != nil {
		return err
	}
	state, err := filepath.EvalSymlinks(g.state)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(f.Dir) || f.File == "" && (inside(home, f.Dir) || inside(state, f.Dir)) || inside(f.Dir, state) {
		return fmt.Errorf("%s is not a folder of a server", f.Dir)
	}
	at := f.Dir
	for {
		if _, err := os.Lstat(at); err == nil {
			break
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		at = filepath.Dir(at)
	}
	if real, err := filepath.EvalSymlinks(at); err != nil || real != at {
		return fmt.Errorf("%s leads to another folder now", at)
	}
	t, err := os.CreateTemp(at, ".agentguard-*")
	if err != nil {
		return fmt.Errorf("%s cannot be changed", at)
	}
	t.Close()
	return os.Remove(t.Name())
}

// ready finds out about every problem before anything is changed.
func (g *guard) ready(v *version) ([]sbom.Folder, error) {
	var dirs []sbom.Folder
	good := map[string]bool{"": true}
	for _, c := range v.Folders {
		dirs = append(dirs, c.Folder)
		if err := g.checkPlace(c.Folder); err != nil {
			return nil, err
		}
		for _, e := range c.Files {
			if good[e.Hash] {
				continue
			}
			f, err := os.Open(filepath.Join(g.storeDir(), e.Hash))
			if err != nil {
				return nil, fmt.Errorf("the copy of version %d is not complete", v.Number)
			}
			h, err := hashOf(f)
			f.Close()
			if err != nil || h != e.Hash {
				return nil, fmt.Errorf("the copy of version %d is damaged", v.Number)
			}
			good[e.Hash] = true
		}
	}
	return dirs, nil
}

func (g *guard) rollback(name string, number int) error {
	lock, err := g.lockStore()
	if err != nil {
		return err
	}
	defer lock.Close()
	l, a, err := g.kept(name)
	if err != nil {
		return err
	}
	v, err := pick(l, a, name, number)
	if err != nil {
		return err
	}
	dirs, err := g.ready(v)
	if err != nil {
		return err
	}
	now, err := lookAll(dirs, hashOf)
	if err != nil {
		return err
	}
	var notes []string
	for _, p := range slices.Sorted(maps.Keys(v.Programs)) {
		h := ""
		if f, err := os.Open(p); err == nil {
			h, _ = hashOf(f)
			f.Close()
		}
		if h != v.Programs[p] {
			notes = append(notes, p+" has changed since then and is not restored, so you will have to approve the server again")
		}
	}
	if o := a.Items[v.Key]; o != nil && !o.SameCommand(v.Approval) {
		notes = append(notes, "it was approved with another command: put that one back into the agent's settings")
	}
	err = dialog.Confirm(fmt.Sprintf("Go back to version %d?", v.Number), func(w io.Writer) {
		fmt.Fprintf(w, "%s: version %d, %s, approved %s\n", name, v.Number, dialog.Clean(v.Label), v.Approval.Approved.Local().Format("2006-01-02 15:04"))
		for _, d := range dirs {
			fmt.Fprintln(w, "  in "+dialog.Clean(filepath.Join(d.Dir, d.File)))
		}
		changes := compare(now, v)
		if len(changes) == 0 {
			fmt.Fprintln(w, "  its files are still the same")
		} else {
			fmt.Fprintln(w, "This changes:")
			g.showChanges(w, changes, promptLines, "")
			fmt.Fprintf(w, "Files it replaces or removes are moved to %s\n", dialog.Clean(filepath.Join(g.state, "replaced", name)))
		}
		fmt.Fprintln(w, "It will be stopped meanwhile. Then it will be allowed to:")
		if v.Approval.Allow != nil {
			for _, line := range describe(v.Approval.Allow) {
				fmt.Fprintln(w, "  "+dialog.Clean(line))
			}
		}
		fmt.Fprintln(w, "  note: an old version can have known vulnerabilities; approve with --osv checks that")
		for _, n := range notes {
			fmt.Fprintln(w, "  note: "+dialog.Clean(n))
		}
	})
	if err != nil {
		return err
	}

	// Signed before anything is changed, as that can fail.
	a.Items[v.Key] = v.Approval
	b, err := g.signed(a)
	if err != nil {
		return err
	}
	_, err = os.Lstat(g.stopFile(name))
	wasStopped := err == nil
	if err := g.mark(name); err != nil {
		return err
	}
	aside, err := g.restore(name, v, dirs, b)
	if err != nil {
		g.log(name, "rollback failed", err.Error())
		return fmt.Errorf("%w. %s stays stopped: try again, or approve it as it is and use agentguard resume", err, name)
	}
	if !wasStopped {
		if err := os.Remove(g.stopFile(name)); err != nil {
			return err
		}
	}
	g.log(name, "rolled back", fmt.Sprintf("version %d", v.Number))
	fmt.Fprintf(g.out, "%s is back at version %d. Restart it in the agent.\n", name, v.Number)
	if aside != "" {
		fmt.Fprintf(g.out, "What it replaced is in %s\n", dialog.Clean(aside))
	}
	if g.stopped(name) {
		fmt.Fprintf(g.out, "It is still stopped, as before: agentguard resume\n")
	}
	for _, n := range notes {
		fmt.Fprintln(g.out, "note: "+dialog.Clean(n))
	}
	return nil
}

// restore puts back the files and then the approval. The server is stopped,
// and stays so if this fails.
func (g *guard) restore(name string, v *version, dirs []sbom.Folder, approvals []byte) (string, error) {
	// Whoever runs it holds this lock, and ends because it is stopped.
	running, err := g.lockAlone(name)
	if err != nil {
		return "", fmt.Errorf("it is still running (%w)", err)
	}
	defer running.Close()
	now, err := lookAll(dirs, hashOf)
	if err != nil {
		return "", err
	}
	aside := ""
	if len(compare(now, v)) > 0 {
		parent := filepath.Join(g.state, "replaced", name)
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return "", err
		}
		if aside, err = os.MkdirTemp(parent, time.Now().Format("2006-01-02T150405-")+"*"); err != nil {
			return "", err
		}
	}
	for i, c := range v.Folders {
		if err := g.restoreFolder(c, now[i], aside); err != nil {
			return "", err
		}
	}
	if now, err = lookAll(dirs, hashOf); err != nil {
		return "", err
	}
	if len(compare(now, v)) > 0 {
		return "", errors.New("something else is changing the files at the same time")
	}
	if err := dialog.Save(g.approvals(), approvals); err != nil {
		return "", err
	}
	return aside, os.RemoveAll(filepath.Join(g.state, "servers", name, pycache))
}

// restoreFolder works inside os.Root, so that no link that the server or
// someone else left there can lead it to other files.
func (g *guard) restoreFolder(c, now content, aside string) error {
	if err := os.MkdirAll(c.Dir, 0o755); err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(c.Dir); err != nil || real != c.Dir {
		return fmt.Errorf("%s leads to another folder now", c.Dir)
	}
	root, err := os.OpenRoot(c.Dir)
	if err != nil {
		return err
	}
	defer root.Close()

	var old *os.Root
	for _, p := range slices.Sorted(maps.Keys(now.Files)) {
		if now.Files[p] == c.Files[p] {
			continue
		}
		if old == nil {
			dir := filepath.Join(aside, c.Dir)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
			if old, err = os.OpenRoot(dir); err != nil {
				return err
			}
			defer old.Close()
		}
		if err := setAside(root, old, p, now.Files[p]); err != nil {
			return err
		}
		if _, stays := c.Files[p]; stays {
			continue // replaced below in one step
		}
		if err := root.Remove(p); err != nil {
			return err
		}
		// Folders that are empty now go too; for others this fails.
		for d := path.Dir(p); d != "." && root.Remove(d) == nil; d = path.Dir(d) {
		}
	}
	for _, p := range slices.Sorted(maps.Keys(c.Files)) {
		if e := c.Files[p]; now.Files[p] != e {
			if err := g.putBack(root, p, e); err != nil {
				return err
			}
		}
	}
	if _, ok := c.Files["pyvenv.cfg"]; ok {
		// uvx starts the newest environment that fits.
		return root.Chtimes("pyvenv.cfg", time.Now(), time.Now())
	}
	return nil
}

func setAside(from, to *os.Root, p string, e entry) error {
	if err := to.MkdirAll(path.Dir(p), 0o700); err != nil {
		return err
	}
	if e.Hash == "" {
		return to.Symlink(e.Link, p)
	}
	r, err := openIn(from, p)
	if err != nil {
		return err
	}
	defer r.Close()
	w, err := to.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, r)
	return cmp.Or(err, w.Close())
}

func (g *guard) putBack(root *os.Root, p string, e entry) error {
	if err := root.MkdirAll(path.Dir(p), 0o755); err != nil {
		return err
	}
	tmp := path.Join(path.Dir(p), fmt.Sprintf(".agentguard-%d", time.Now().UnixNano()))
	if e.Hash == "" {
		if err := root.Symlink(e.Link, tmp); err != nil {
			return err
		}
	} else {
		r, err := os.Open(filepath.Join(g.storeDir(), e.Hash))
		if err != nil {
			return err
		}
		defer r.Close()
		w, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		h, err := hashOf(io.TeeReader(r, w))
		if err == nil && h != e.Hash {
			err = errors.New("the copy is damaged")
		}
		if err = cmp.Or(err, w.Chmod(e.Mode.Perm()), w.Close()); err != nil {
			root.Remove(tmp)
			return err
		}
	}
	// A rename leaves other names of the same file alone: uv and pnpm link
	// one file into many places.
	if err := root.Rename(tmp, p); err != nil {
		root.Remove(tmp)
		return err
	}
	return nil
}
