package sbom

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func gitSHA(s string) string {
	return fmt.Sprintf("%x", sha1.Sum(fmt.Appendf(nil, "blob %d\x00%s", len(s), s)))
}

func sha(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }

func TestHuggingFace(t *testing.T) {
	m := newMachine(t)
	hub := ".cache/huggingface/hub/"
	repo := hub + "models--Acme--Tiny/"
	snap := repo + "snapshots/" + testCommit + "/"
	blob := func(name, hash, content string) {
		m.write(repo+"blobs/"+hash, content)
		m.link("../../blobs/"+hash, snap+name)
	}
	config := `{"auto_map":{"AutoModel":"other/code--model.Net","AutoConfig":["local.C",null]}}`
	blob("config.json", gitSHA(config), config)
	blob("pytorch_model.bin", sha("PK\x03\x04weights"), "PK\x03\x04weights")
	blob("data.bin", sha("plain"), "plain")
	blob("model.py", gitSHA("import os"), "import os")
	// Newer versions keep large files in a store that models share.
	m.write(hub+"blobs/ab/xethash", "shared")
	m.link("../../blobs/ab/xethash", repo+"blobs/"+sha("shared"))
	m.link("../../blobs/"+sha("shared"), snap+"model.safetensors")

	found, rep := m.addons()
	a := found["model Acme/Tiny"]
	if a == nil || len(a.Gaps) != 0 || a.Package.Fingerprint == "" || a.Package.PURL() != "pkg:huggingface/Acme/Tiny@"+testCommit {
		t.Fatalf("%+v", a)
	}
	for _, n := range []string{"5 files", "1 file can run code when loaded (Python pickle format): pytorch_model.bin", "code from another model: other/code", "Python code, which runs if the program using it allows that: model.py", "every file matches"} {
		if !has(a.Notes, n) {
			t.Errorf("no note %q in %q", n, a.Notes)
		}
	}
	var out bytes.Buffer
	rep.WriteCycloneDX(&out, time.Unix(0, 0), m.home)
	var doc cdxDoc
	json.Unmarshal(out.Bytes(), &doc)
	if len(doc.Components) != 1 || doc.Components[0].Type != "machine-learning-model" || strings.Contains(out.String(), m.home) {
		t.Errorf("%s", out.String())
	}

	m.write(hub+"blobs/ab/xethash", "Shared")
	m.write(snap+"extra.txt", "x")
	m.write("elsewhere", "x")
	m.link(m.home+"/elsewhere", snap+"away.txt")
	m.link("nowhere", snap+"gone.txt")
	big, _ := os.Create(m.home + "/" + snap + "big.safetensors")
	big.Truncate(maxSmallFile + 1)
	big.Close()
	found, _ = m.addons()
	a = found["model Acme/Tiny"]
	if !has(a.Notes, "WARNING: a file does not match its recorded hash: model.safetensors") || has(a.Notes, "every file") || a.Package.Fingerprint != "" {
		t.Errorf("%+v", a)
	}
	for _, g := range []string{"files without a recorded hash", "outside the model cache: away.txt", "missing or cannot be read: gone.txt", "1 large file"} {
		if !has(a.Gaps, g) {
			t.Errorf("no gap %q in %q", g, a.Gaps)
		}
	}
	for _, a := range FindAddons(Host(), Env{Home: m.home, HashModels: true}) {
		if a.Package.Fingerprint == "" || has(a.Gaps, "large file") {
			t.Errorf("%+v", a)
		}
	}
}

func TestOllama(t *testing.T) {
	m := newMachine(t)
	d := ".ollama/models/"
	layer := func(kind, content string) string {
		m.write(d+"blobs/sha256-"+sha(content), content)
		return fmt.Sprintf(`{"mediaType":"application/vnd.ollama.image.%s","digest":"sha256:%s","size":1}`, kind, sha(content))
	}
	m.write(d+"manifests/registry.ollama.ai/library/tiny/1b", `{"config":`+layer("config", "{}")+`,"layers":[`+
		layer("model", "GGUF")+","+layer("system", "obey\u200b")+","+layer("adapter", "lora")+`]}`)
	m.write(d+"manifests/hf.co/acme/other/latest", `{"layers":[{"digest":"sha256:../../../../etc/passwd"},{"mediaType":"x.model","digest":"sha256:`+sha("gone")+`"},7]}`)
	m.write(d+"manifests/registry.ollama.ai/library/broken/latest", `{`)
	m.write(".lmstudio/models/pub/mod/w.gguf", "GGUF")
	found, _ := m.addons()
	a := found["model tiny"]
	if a == nil || a.Package.Version != "1b" || len(a.Gaps) != 0 || a.Package.Integrity == "" || a.Package.Fingerprint == "" {
		t.Fatalf("%+v", a)
	}
	if !has(a.Notes, "system: WARNING: contains 1 invisible") || !has(a.Notes, "adapter") || !has(a.Notes, "every file matches") {
		t.Errorf("%q", a.Notes)
	}
	if a := found["model hf.co/acme/other"]; a == nil || !has(a.Gaps, "no valid hash") || !has(a.Gaps, "missing") {
		t.Errorf("%+v", a)
	}
	if a := found["model broken"]; a == nil || !has(a.Gaps, "description") {
		t.Errorf("%+v", a)
	}
	if a := found["model pub/mod"]; a == nil || !has(a.Gaps, "LM Studio records no") || a.Package.Fingerprint == "" {
		t.Errorf("%+v", a)
	}
	m.write(d+"blobs/sha256-"+sha("GGUF"), "EVIL")
	if found, _ = m.addons(); !has(found["model tiny"].Notes, "WARNING: a file does not match") {
		t.Error("a changed model is not noticed")
	}
}

func TestHostileModels(t *testing.T) {
	m := newMachine(t)
	s := ".cache/huggingface/hub/models--a--b/snapshots/x/"
	m.write(s+"config.json", `{"auto_map":[1,{"a":"--"}]}`)
	m.link("..", s+"loop")
	m.link("/dev/zero", s+"zero.bin")
	m.link("self.bin", s+"self.bin")
	if err := syscall.Mkfifo(m.home+"/"+s+"pipe.bin", 0o600); err != nil {
		t.Fatal(err)
	}
	m.write(".cache/huggingface/hub/models--../snapshots/y/x", "")
	m.link("/", ".lmstudio/models/evil/root")
	m.write(".ollama/models/manifests/a/b/c/d", `{"layers":[{"digest":"sha256:`+strings.Repeat("a", 64)+`"}]}`)
	m.link("/dev/zero", ".ollama/models/blobs/sha256-"+strings.Repeat("a", 64))
	done := make(chan map[string]*Addon)
	go func() { f, _ := m.addons(); done <- f }()
	select {
	case f := <-done:
		if a := f["model evil/root"]; a != nil && (len(a.Notes) > 0 || a.Package.Fingerprint != "") {
			t.Errorf("%+v", a)
		}
		if a := f["model a/b"]; a == nil || !has(a.Gaps, "missing or cannot be read: zero.bin") || !has(a.Gaps, "missing or cannot be read: pipe.bin") {
			t.Errorf("%+v", a)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the scan hangs")
	}
}
