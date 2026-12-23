package sbom

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"
	"time"
)

// Limits for images. Their archives are untrusted.
const (
	maxImageFiles = 2_000_000
	maxImageBytes = 64 << 30 // unpacked; files count twice
	maxKeptBytes  = 1 << 30  // held in memory
	maxLinks      = 100
)

// Image is a container image read from a "docker save" archive. Nothing in it
// is run or written to disk: file names, hashes and the few files that
// describe packages are kept in memory.
type Image struct {
	ID      string   // SHA-256 of its configuration
	Tags    []string // as saved
	digests []string // manifest digests in the archive
	arch    string
	entry   []string
	cmd     []string
	env     map[string]string
	workdir string
	root    *node
	gaps    []string
	sub     *scanner
}

// ReadImages reads every image in an archive made by "docker save" or
// "podman save".
func ReadImages(r io.ReaderAt, size int64, withCode bool) ([]*Image, error) {
	a := archive{r: r, files: map[string]section{}}
	sr := io.NewSectionReader(r, 0, size)
	tr := tar.NewReader(sr)
	links := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil || len(a.files) > maxImageFiles {
			return nil, errors.New("not an image archive, or a damaged one")
		}
		name := path.Clean("/" + h.Name)
		switch h.Typeflag {
		case tar.TypeReg:
			off, err := sr.Seek(0, io.SeekCurrent)
			if err != nil {
				return nil, err
			}
			a.files[name] = section{off, h.Size}
		case tar.TypeSymlink: // old versions of docker link equal layers
			links[name] = path.Join(path.Dir(name), h.Linkname)
		}
	}
	for name, to := range links {
		if f, ok := a.files[to]; ok {
			a.files[name] = f
		}
	}
	b, err := a.read("/manifest.json")
	if err != nil {
		return nil, errors.New("no manifest.json: make the archive with \"docker save\"")
	}
	var list []map[string]json.RawMessage
	if json.Unmarshal(b, &list) != nil || len(list) == 0 {
		return nil, errors.New("its manifest.json cannot be read")
	}
	var digests []string
	if b, err := a.read("/index.json"); err == nil && len(list) == 1 {
		var ms []map[string]json.RawMessage
		json.Unmarshal(object(b)["manifests"], &ms)
		for _, m := range ms {
			digests = append(digests, text(m["digest"]))
		}
	}
	var out []*Image
	for _, m := range list {
		img, err := a.image(m, withCode)
		if err != nil {
			return nil, err
		}
		img.digests = digests
		out = append(out, img)
	}
	return out, nil
}

type section struct{ off, size int64 }

type archive struct {
	r     io.ReaderAt
	files map[string]section
}

func (a *archive) open(name string) (io.Reader, error) {
	f, ok := a.files[path.Clean("/"+name)]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return io.NewSectionReader(a.r, f.off, f.size), nil
}

func (a *archive) read(name string) ([]byte, error) {
	r, err := a.open(name)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(r, maxManifest+1))
	if err == nil && len(b) > maxManifest {
		err = errors.New("too large")
	}
	return b, err
}

func list(b json.RawMessage) []string {
	var l []string
	json.Unmarshal(b, &l)
	return l
}

func (a *archive) image(m map[string]json.RawMessage, withCode bool) (*Image, error) {
	b, err := a.read(text(m["Config"]))
	if err != nil {
		return nil, errors.New("its image configuration cannot be read")
	}
	id := sha256.Sum256(b)
	doc := object(b)
	cfg := object(doc["config"])
	img := &Image{
		ID: hex.EncodeToString(id[:]), Tags: list(m["RepoTags"]), arch: text(doc["architecture"]),
		entry: list(cfg["Entrypoint"]), cmd: list(cfg["Cmd"]), workdir: text(cfg["WorkingDir"]),
		env: map[string]string{}, root: &node{mode: fs.ModeDir, kids: map[string]*node{}},
	}
	for _, e := range list(cfg["Env"]) {
		k, v, _ := strings.Cut(e, "=")
		if k == "PATH" || k == "HOME" { // the rest can hold secrets
			img.env[k] = v
		}
	}
	layers := list(m["Layers"])
	ids := list(object(doc["rootfs"])["diff_ids"])
	if len(ids) != len(layers) {
		img.gaps = append(img.gaps, "the image does not name the hash of every layer, so the archive cannot be checked")
		ids = nil
	}
	b2 := budget{files: maxImageFiles, bytes: maxImageBytes, kept: maxKeptBytes, code: withCode}
	for i, l := range layers {
		r, err := a.open(l)
		if err != nil {
			return nil, errors.New("the archive lacks a layer of the image")
		}
		sum, err := img.layer(r, i+1, &b2)
		if err != nil {
			return nil, fmt.Errorf("a layer of the image cannot be read: %w", err)
		}
		if ids != nil && ids[i] != "sha256:"+sum {
			img.gaps = append(img.gaps, fmt.Sprintf("layer %d does not match the hash in the image: the archive was changed", i+1))
		}
	}
	return img, nil
}

type budget struct {
	code        bool // keep code files too, for CheckCode
	files       int
	bytes, kept int64
}

type limited struct {
	r io.Reader
	b *budget
}

func (l limited) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	if l.b.bytes -= int64(n); l.b.bytes < 0 {
		return n, errors.New("too large when unpacked")
	}
	return n, err
}

// layer puts one layer on top of the files so far and returns its SHA-256.
func (img *Image) layer(r io.Reader, num int, b *budget) (string, error) {
	br := bufio.NewReader(r)
	magic, _ := br.Peek(4)
	r = br
	switch {
	case bytes.HasPrefix(magic, []byte{0x1f, 0x8b}):
		gz, err := gzip.NewReader(br)
		if err != nil {
			return "", err
		}
		r = gz
	case bytes.Equal(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return "", errors.New("zstd compression is not supported yet")
	}
	h := sha256.New()
	r = io.TeeReader(limited{r, b}, h)
	tr := tar.NewReader(r)
	for {
		e, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		if b.files--; b.files < 0 {
			return "", errors.New("too many files")
		}
		if err := img.add(e, tr, num, b); err != nil {
			return "", err
		}
	}
	if _, err := io.Copy(io.Discard, r); err != nil { // padding counts too
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type node struct {
	name  string
	mode  fs.FileMode
	link  string
	size  int64
	sum   []byte
	data  []byte
	kept  bool
	layer int
	kids  map[string]*node
}

func (img *Image) add(e *tar.Header, r io.Reader, num int, b *budget) error {
	name := path.Clean("/" + e.Name)
	if name == "/" {
		return nil
	}
	base := path.Base(name)
	parent, err := img.mkdirs(path.Dir(name), num)
	if err != nil {
		return nil // below something that is not a folder: it cannot exist
	}
	if base == ".wh..wh..opq" {
		parent.prune(num)
		return nil
	}
	if gone, ok := strings.CutPrefix(base, ".wh."); ok {
		if k := parent.kids[gone]; k != nil {
			if k.prune(num); k.layer < num && len(k.kids) == 0 {
				delete(parent.kids, gone)
			}
		}
		return nil
	}
	n := &node{name: base, layer: num, size: e.Size, mode: fs.FileMode(e.Mode).Perm()}
	switch e.Typeflag {
	case tar.TypeDir:
		if old := parent.kids[base]; old != nil && old.kids != nil {
			old.layer = num
			return nil
		}
		n.mode |= fs.ModeDir
		n.kids = map[string]*node{}
	case tar.TypeReg:
		// A few bytes can stand for a huge file with holes.
		if b.bytes -= e.Size; b.bytes < 0 {
			return errors.New("too large when unpacked")
		}
		h := sha256.New()
		if b.kept >= e.Size && (e.Size <= maxLockfile && keep(name, n.mode, e.Size) ||
			// half is left for the files above, which say what is installed
			b.code && e.Size <= maxCode && isCode(name) && b.kept-e.Size > maxKeptBytes/2) {
			var buf bytes.Buffer
			if _, err := io.Copy(io.MultiWriter(h, &buf), r); err != nil {
				return err
			}
			b.kept -= e.Size
			n.data, n.kept = buf.Bytes(), true
		} else if _, err := io.Copy(h, r); err != nil {
			return err
		}
		n.sum = h.Sum(nil)
	case tar.TypeSymlink:
		n.mode, n.link = fs.ModeSymlink|0o777, e.Linkname
	case tar.TypeLink:
		old, _, err := img.lookup("/"+e.Linkname, false)
		if err != nil || old.kids != nil {
			return nil
		}
		c := *old
		c.name, c.layer = base, num
		n = &c
	default:
		n.mode |= fs.ModeDevice
	}
	parent.kids[base] = n
	return nil
}

func isCode(name string) bool {
	_, ok := codeLang[strings.ToLower(path.Ext(name))]
	return ok
}

// keep tells which files are needed later; of the others only the hash is.
func keep(name string, mode fs.FileMode, size int64) bool {
	switch path.Base(name) {
	case "package.json", "package-lock.json", ".package-lock.json", "pyproject.toml", "pyvenv.cfg",
		"METADATA", "PKG-INFO", "RECORD", "entry_points.txt", "direct_url.json", "os-release":
		return true
	}
	return name == "/var/lib/dpkg/status" || name == "/lib/apk/db/installed" || name == "/usr/lib/apk/db/installed" ||
		path.Dir(name) == "/var/lib/dpkg/status.d" ||
		strings.HasSuffix(name, ".pth") || strings.HasSuffix(name, ".egg-info") ||
		(mode&0o111 != 0 && size <= 1<<16) // start scripts
}

// prune removes everything that comes from a lower layer.
func (n *node) prune(num int) {
	for name, k := range n.kids {
		k.prune(num)
		if k.layer < num && len(k.kids) == 0 {
			delete(n.kids, name)
		}
	}
}

func (img *Image) mkdirs(dir string, num int) (*node, error) {
	if n, _, err := img.lookup(dir, true); err == nil {
		if n.kids == nil {
			return nil, errors.New("not a folder")
		}
		return n, nil
	}
	parent, err := img.mkdirs(path.Dir(dir), num)
	if err != nil {
		return nil, err
	}
	base := path.Base(dir)
	if parent.kids[base] != nil {
		return nil, errors.New("not a folder") // e.g. a broken link
	}
	n := &node{name: base, mode: fs.ModeDir | 0o755, layer: num, kids: map[string]*node{}}
	parent.kids[base] = n
	return n, nil
}

// lookup finds a path inside the image. Links and ".." cannot leave it.
func (img *Image) lookup(p string, follow bool) (*node, string, error) {
	todo := strings.Split(p, "/")
	stack, names := []*node{img.root}, []string{}
	links := 0
	for len(todo) > 0 {
		c := todo[0]
		todo = todo[1:]
		cur := stack[len(stack)-1]
		switch c {
		case "", ".":
			continue
		case "..":
			if len(names) > 0 {
				stack, names = stack[:len(stack)-1], names[:len(names)-1]
			}
			continue
		}
		k := cur.kids[c]
		if k == nil {
			return nil, "", fs.ErrNotExist
		}
		if k.mode&fs.ModeSymlink != 0 && (follow || len(todo) > 0) {
			if links++; links > maxLinks || len(todo) > 10_000 {
				return nil, "", errors.New("too many links")
			}
			if path.IsAbs(k.link) {
				stack, names = stack[:1], names[:0]
			}
			todo = append(strings.Split(k.link, "/"), todo...)
			continue
		}
		stack, names = append(stack, k), append(names, c)
	}
	return stack[len(stack)-1], "/" + strings.Join(names, "/"), nil
}

func (img *Image) get(op, p string, follow bool) (*node, error) {
	n, _, err := img.lookup(p, follow)
	if err != nil {
		return nil, &fs.PathError{Op: op, Path: p, Err: err}
	}
	return n, nil
}

func (img *Image) Stat(p string) (fs.FileInfo, error) {
	n, err := img.get("stat", p, true)
	if err != nil {
		return nil, err
	}
	return n, nil
}

func (img *Image) Lstat(p string) (fs.FileInfo, error) {
	n, err := img.get("lstat", p, false)
	if err != nil {
		return nil, err
	}
	return n, nil
}

func (img *Image) ReadDir(p string) ([]fs.DirEntry, error) {
	n, err := img.get("readdir", p, true)
	if err != nil {
		return nil, err
	}
	if n.kids == nil {
		return nil, &fs.PathError{Op: "readdir", Path: p, Err: errors.New("not a folder")}
	}
	out := make([]fs.DirEntry, 0, len(n.kids))
	for _, k := range n.kids {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

func (img *Image) Open(p string) (io.ReadCloser, error) {
	n, err := img.get("open", p, true)
	if err == nil && !n.mode.IsRegular() {
		err = &fs.PathError{Op: "open", Path: p, Err: errNotRegular}
	}
	if err == nil && !n.kept {
		err = &fs.PathError{Op: "open", Path: p, Err: errors.New("content not kept")}
	}
	if err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(n.data)), nil
}

func (img *Image) EvalSymlinks(p string) (string, error) {
	_, real, err := img.lookup(p, true)
	if err != nil {
		return "", &fs.PathError{Op: "evalsymlinks", Path: p, Err: err}
	}
	return real, nil
}

// Sum256 returns the hash taken while the layer was read.
func (img *Image) Sum256(p string) ([]byte, int64, error) {
	n, err := img.get("open", p, true)
	if err != nil {
		return nil, 0, err
	}
	if n.sum == nil {
		return nil, 0, errNotRegular
	}
	return n.sum, n.size, nil
}

func (n *node) Name() string               { return n.name }
func (n *node) Size() int64                { return n.size }
func (n *node) Mode() fs.FileMode          { return n.mode }
func (n *node) ModTime() time.Time         { return time.Time{} }
func (n *node) IsDir() bool                { return n.kids != nil }
func (n *node) Sys() any                   { return nil }
func (n *node) Type() fs.FileMode          { return n.mode.Type() }
func (n *node) Info() (fs.FileInfo, error) { return n, nil }
