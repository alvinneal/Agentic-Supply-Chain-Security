package sbom

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
)

// maxSmallFile is the size up to which a model's files are always checked.
// Weights are larger, and hashing them takes long.
const maxSmallFile = 32 << 20

var (
	blobRE   = regexp.MustCompile(`^sha256:([0-9a-f]{64})$`)
	gitSHARE = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// Python objects: loading one can run any code its author put there.
	pickleExt = set(".pt .pth .ckpt .pkl .pickle .joblib .dill")
)

type modelFile struct {
	name string
	real string
	want string // recorded hash: 64 hex digits SHA-256, 40 the hash Git uses
}

func (x *finder) models() {
	dirs := []string{x.env.OllamaModels, path.Join(x.env.Home, ".ollama/models"), "/usr/share/ollama/.ollama/models"}
	for _, d := range uniq(dirs) {
		if d != "" {
			x.ollama(d)
		}
	}
	hub := x.env.HuggingFace
	if hub == "" {
		hub = path.Join(x.env.Home, ".cache/huggingface/hub")
	}
	for _, repo := range x.dirs(hub) {
		if name, ok := strings.CutPrefix(path.Base(repo), "models--"); ok {
			x.huggingFace(hub, repo, strings.Replace(name, "--", "/", 1))
		}
	}
	for _, publisher := range x.dirs(path.Join(x.env.Home, ".lmstudio/models")) {
		for _, d := range x.dirs(publisher) {
			if a, isNew := x.add("model", path.Base(publisher)+"/"+path.Base(d), d, ".", "LM Studio", false); isNew {
				a.gap("LM Studio records no version or hash of it")
				x.model(a, x.modelFiles(a, d, nil))
			}
		}
	}
}

// model checks the files of a model and says what they can do.
func (x *finder) model(a *Addon, files []modelFile) {
	p := a.Package
	p.root = "" // its files are hashed here
	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })
	sum := sha256.New()
	total, unchecked, uncheckedSize, unrecorded := int64(0), 0, int64(0), 0
	good := 0 // files that match their recorded hash
	var pickles, code []string
	for _, f := range files {
		st, err := x.fs.Stat(f.real)
		if err != nil || !st.Mode().IsRegular() {
			a.gap("a file is missing or cannot be read: %s", printable(f.name))
			continue
		}
		total += st.Size()
		switch ext := strings.ToLower(path.Ext(f.name)); {
		case pickleExt[ext], ext == ".bin" && x.isPickle(f.real):
			pickles = append(pickles, printable(f.name))
		case ext == ".py":
			code = append(code, printable(f.name))
		case path.Base(f.name) == "config.json" || path.Base(f.name) == "tokenizer_config.json":
			if b, err := readFile(x.fs, f.real, maxManifest); err == nil {
				for _, r := range foreignCode(b) {
					a.note("its configuration names code from another model: %s", printable(r))
				}
			}
		}
		if f.want == "" {
			unrecorded++
		}
		if st.Size() > maxSmallFile && !x.env.HashModels {
			unchecked++
			uncheckedSize += st.Size()
			continue
		}
		git, sha, err := x.modelHash(f.real, st.Size())
		if err != nil {
			a.gap("a file cannot be read: %s", printable(f.name))
			continue
		}
		if f.want != "" && (f.want == git || f.want == sha) {
			good++
		} else if f.want != "" {
			a.note("WARNING: a file does not match its recorded hash: %s", printable(f.name))
		}
		line(sum, "file", f.name, sha)
	}
	a.note("%s, %s", count(len(files), "file"), size(total))
	if good == len(files) && good > 0 {
		a.note("every file matches its recorded hash")
	}
	if len(pickles) > 0 {
		a.note("%s can run code when loaded (Python pickle format): %s", count(len(pickles), "file"), some(pickles))
	}
	if len(code) > 0 {
		a.note("brings Python code, which runs if the program using it allows that: %s", some(code))
	}
	if unchecked > 0 {
		a.gap("%s (%s) not checked; --hash-models does that", count(unchecked, "large file"), size(uncheckedSize))
	}
	if unrecorded > 0 && a.Agents[0] != "LM Studio" {
		a.gap("%s without a recorded hash", count(unrecorded, "file"))
	}
	if unchecked == 0 && len(files) > 0 {
		p.Fingerprint = hex.EncodeToString(sum.Sum(nil))
	}
}

func size(n int64) string {
	if n >= 1e9 {
		return fmt.Sprintf("%.1f GB", float64(n)/1e9)
	}
	return fmt.Sprintf("%.1f MB", float64(n)/1e6)
}

// modelHash returns the hash Git gives a file, and its SHA-256.
func (x *finder) modelHash(p string, n int64) (git, sha string, err error) {
	rc, err := x.fs.Open(p)
	if err != nil {
		return "", "", err
	}
	defer rc.Close()
	h := sha256.New()
	w := io.Writer(h)
	var g hash.Hash
	if n <= maxSmallFile { // Hugging Face uses Git's hash for small files only
		g = sha1.New()
		fmt.Fprintf(g, "blob %d\x00", n)
		w = io.MultiWriter(h, g)
	}
	m, err := io.Copy(w, io.LimitReader(rc, n+1))
	if err == nil && m != n {
		err = errors.New("it changed while it was read")
	}
	if g != nil {
		git = hex.EncodeToString(g.Sum(nil))
	}
	return git, hex.EncodeToString(h.Sum(nil)), err
}

// isPickle tells PyTorch weights from other files that end in .bin.
func (x *finder) isPickle(p string) bool {
	rc, err := x.fs.Open(p)
	if err != nil {
		return true // the careful answer
	}
	defer rc.Close()
	var b [4]byte
	n, _ := io.ReadFull(rc, b[:])
	return n > 0 && (b[0] == 0x80 || bytes.Equal(b[:n], []byte("PK\x03\x04")))
}

// foreignCode finds "owner/model--module.Class" in the auto_map of a
// configuration: Python code that comes from another model.
func foreignCode(b []byte) []string {
	seen := map[string]bool{}
	m := object(object(b)["auto_map"])
	for _, v := range m {
		for _, s := range append(texts(v), text(v)) {
			if repo, _, ok := strings.Cut(s, "--"); ok {
				seen[repo] = true
			}
		}
	}
	return keys(seen)
}

// modelFiles lists the files below dir. hashes maps a file's real path to its
// recorded hash; nil means nothing was recorded.
func (x *finder) modelFiles(a *Addon, dir string, hashes map[string]string) []modelFile {
	var out []modelFile
	n := 0
	var walk func(rel string, depth int)
	walk = func(rel string, depth int) {
		ents, err := x.fs.ReadDir(path.Join(dir, rel))
		if err != nil {
			a.gap("a folder cannot be read")
			return
		}
		for _, e := range ents {
			if n++; n > maxPkgFiles || depth > 20 {
				a.gap("it has too many files or folders to list them all")
				return
			}
			r := path.Join(rel, e.Name())
			if e.IsDir() {
				walk(r, depth+1)
				continue
			}
			real, err := x.fs.EvalSymlinks(path.Join(dir, r))
			if err != nil {
				real = path.Join(dir, r) // reported as missing
			}
			out = append(out, modelFile{r, real, hashes[real]})
		}
	}
	walk("", 0)
	return out
}

func (x *finder) huggingFace(hub, repo, name string) {
	hashes := map[string]string{}
	ents, _ := x.fs.ReadDir(path.Join(repo, "blobs"))
	for _, e := range ents {
		// The name is the hash. The file itself can lie in a store that
		// several models share.
		if n := e.Name(); gitSHARE.MatchString(n) || sha256RE.MatchString(n) {
			if real, err := x.fs.EvalSymlinks(path.Join(repo, "blobs", n)); err == nil {
				hashes[real] = n
			}
		}
	}
	realHub, err := x.fs.EvalSymlinks(hub)
	if err != nil {
		return
	}
	for _, snap := range x.dirs(path.Join(repo, "snapshots")) {
		a, isNew := x.add("model", name, snap, ".", "programs that use Hugging Face", false)
		if !isNew {
			continue
		}
		commit := path.Base(snap)
		a.Package.Resolved = publicURL("https://huggingface.co/" + name)
		if gitSHARE.MatchString(commit) {
			a.Package.Version, a.Package.Commit = commit, commit
		} else {
			a.gap("its folder is not named after a commit")
		}
		files := x.modelFiles(a, snap, hashes)
		for _, f := range files {
			if !inside(f.real, realHub) {
				a.gap("a file links to a place outside the model cache: %s", printable(f.name))
			}
		}
		x.model(a, files)
	}
}

func (x *finder) ollama(dir string) {
	root := path.Join(dir, "manifests")
	if _, err := x.fs.ReadDir(root); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			a, _ := x.add("model", "Ollama models", dir, "manifests", "Ollama", false)
			a.Package.root = ""
			a.gap("the folder with Ollama's models cannot be read")
		}
		return
	}
	x.each(root, "", func(p string) {
		rel := strings.Split(strings.TrimPrefix(p, root+"/"), "/")
		if len(rel) != 4 { // registry, owner, model, tag
			return
		}
		name := strings.TrimPrefix(strings.Join(rel[:3], "/"), "registry.ollama.ai/")
		a, isNew := x.add("model", strings.TrimPrefix(name, "library/"), path.Dir(p), rel[3], "Ollama", false)
		if !isNew {
			return
		}
		a.Package.Version = rel[3]
		b, err := readFile(x.fs, p, maxManifest)
		m := object(b)
		layers := items(m["layers"])
		if err != nil || len(layers) == 0 {
			a.Package.root = ""
			a.gap("its description cannot be read")
			return
		}
		var files []modelFile
		for i, raw := range append(layers, m["config"]) {
			l := object(raw)
			d := blobRE.FindStringSubmatch(text(l["digest"]))
			if d == nil {
				if raw != nil {
					a.gap("a part has no valid hash")
				}
				continue
			}
			kind := text(l["mediaType"])
			kind = kind[strings.LastIndex(kind, ".")+1:]
			real := path.Join(dir, "blobs", "sha256-"+d[1])
			if r, err := x.fs.EvalSymlinks(real); err == nil {
				real = r
			}
			files = append(files, modelFile{fmt.Sprintf("%02d %s", i, kind), real, d[1]})
			switch kind {
			case "model":
				if h, _ := hex.DecodeString(d[1]); a.Package.Integrity == "" {
					a.Package.Integrity = "sha256-" + base64.StdEncoding.EncodeToString(h)
				}
			case "adapter":
				a.note("an adapter changes how the model behaves")
			case "system", "template", "messages":
				t, _ := readFile(x.fs, real, maxManifest)
				if kind == "system" {
					a.note("has its own system prompt")
				}
				if n := hiddenText(t); n != "" {
					a.note("%s: %s", kind, n)
				}
			}
		}
		x.model(a, files)
	})
}
