package provenance_test

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/provenance"
	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/provenance/provenancetest"
)

// Records as npm and PyPI really gave them.
func TestReal(t *testing.T) {
	r, err := provenance.Sigstore()
	if err != nil {
		t.Fatal(err)
	}
	mine := provenancetest.New()
	other, err := mine.Root()
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		file, source, name, algorithm, sum string
		read                               func(*provenance.Root, []byte) (*provenance.Record, error)
	}{
		{"npm", "https://github.com/modelcontextprotocol/servers", "pkg:npm/%40modelcontextprotocol/server-filesystem@2.5.0", "", "", (*provenance.Root).NPM},
		{"npm-2024", "https://github.com/sigstore/sigstore-js", "pkg:npm/sigstore@3.0.0", "sha512", "3c73227e187710de25a0c7070b3ea5deffe5bb3813df36bef5ff2cb9b1a078c3636c98f31f8223fd8a17dc6beefa46a8b894489557531c70911000d87fe66d78", (*provenance.Root).NPM},
		{"pypi", "https://github.com/modelcontextprotocol/servers", "mcp_server_time-2026.12.18-py3-none-any.whl", "sha256", "d640d8985bcc3611d0e56e68adc066739254316e20b5976e2463c43f9e96d547", (*provenance.Root).PyPI},
	} {
		b, err := os.ReadFile("testdata/" + x.file + ".json")
		if err != nil {
			t.Fatal(err)
		}
		got, err := x.read(r, b)
		if err != nil || got.Source != x.source || got.Workflow != ".github/workflows/release.yml" || got.Subjects[0].Name != x.name || x.sum != "" && !got.Has(x.name, x.algorithm, x.sum) {
			t.Errorf("%s: %+v, %v", x.file, got, err)
		}
		if got, err := x.read(other, b); got != nil || err == nil {
			t.Error(x.file, "is accepted without trust in Sigstore")
		}
		// No changed character may give another result.
		if testing.Short() {
			continue
		}
		for i := 0; i < len(b); i += 23 {
			if b[i] < '0' || b[i] > 'z' {
				continue
			}
			c := bytes.Clone(b)
			if c[i]++; c[i] == b[i] {
				continue
			}
			if y, err := x.read(r, c); err == nil && y != nil && (y.Source != x.source || y.Subjects[0].Name != x.name || y.Commit != got.Commit || x.sum != "" && !y.Has(x.name, x.algorithm, x.sum)) {
				t.Errorf("%s: byte %d changes the result", x.file, i)
			}
		}
	}
}

func TestForged(t *testing.T) {
	const repo, name = "https://github.com/good/mail", "pkg:npm/mail@1.0.0"
	sum := sha512.Sum512([]byte("mail"))
	try := func(change func(*provenancetest.Authority), edit func([]byte) []byte) (*provenance.Record, error) {
		a := provenancetest.New()
		root, err := a.Root()
		if err != nil {
			t.Fatal(err)
		}
		if change != nil {
			change(a)
		}
		b := a.NPM(repo, name, sum[:])
		if edit != nil {
			b = edit(b)
		}
		return root.NPM(b)
	}
	got, err := try(nil, nil)
	if err != nil || got.Source != repo || !got.Has(name, "sha512", hex.EncodeToString(sum[:])) || got.Has("pkg:npm/mail@1.0.1", "sha512", hex.EncodeToString(sum[:])) || got.Has(name, "sha512", "") || got.Has(name, "sha1", "") {
		t.Fatal(got, err)
	}
	type au = provenancetest.Authority
	for i, f := range []func(*au){func(a *au) { a.OtherSignature = true }, func(a *au) { a.OtherCertificate = true }} {
		if got, err := try(f, nil); got != nil || err == nil || !strings.Contains(err.Error(), "holds something else") {
			t.Error(i, got, err)
		}
	}
	for want, f := range map[string]func(*au){
		"signature is wrong":    func(a *au) { a.OtherKey = true },
		"does not confirm it":   func(a *au) { a.ForgedPromise = true },
		"not made by Sigstore":  func(a *au) { b := provenancetest.New(); at := *a; *a = *b; a.At = at.At; a.UseLogs(&at) },
		"not in the public":     func(a *au) { a.Unlisted = true },
		"not valid at that":     func(a *au) { a.Late = true },
		"does not know":         func(a *au) { a.Unlogged = true },
		"holds something else":  func(a *au) { a.OtherLog = true },
		"build service that is": func(a *au) { a.Issuer = "https://evil.invalid" },
	} {
		if got, err := try(f, nil); got != nil || err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, %v", want, got, err)
		}
	}
	// A person's account counts for nothing at npm, and only Google's at PyPI.
	if got, err := try(func(a *au) { a.Email, a.Issuer = "x@evil.invalid", "https://accounts.google.com" }, nil); got != nil || err == nil {
		t.Error(got, err)
	}
	a := provenancetest.New()
	root, _ := a.Root()
	a.Email, a.Issuer = "build@google.invalid", "https://accounts.google.com"
	if got, err := root.PyPI(a.PyPI(repo, "x.whl", sum[:32])); err != nil || got.Source != "the Google account build@google.invalid" {
		t.Error(got, err)
	}
	a.Issuer = "https://github.com/login/oauth"
	if got, err := root.PyPI(a.PyPI(repo, "x.whl", sum[:32])); got != nil || err == nil {
		t.Error(got, err)
	}

	// The payload of one record with the rest of another.
	b := provenancetest.New()
	root, _ = b.Root()
	good, evil := map[string]any{}, map[string]any{}
	json.Unmarshal(b.NPM(repo, name, sum[:]), &good)
	json.Unmarshal(b.NPM("https://github.com/evil/mail", name, make([]byte, 64)), &evil)
	part := func(m map[string]any) map[string]any {
		return m["attestations"].([]any)[0].(map[string]any)["bundle"].(map[string]any)
	}
	part(good)["dsseEnvelope"] = part(evil)["dsseEnvelope"]
	mixed, _ := json.Marshal(good)
	if got, err := root.NPM(mixed); got != nil || err == nil {
		t.Error(got, err)
	}
	for _, s := range []string{`{}`, `{"attestations":[]}`, `{"attestations":[{"predicateType":"https://github.com/npm/attestation"}]}`} {
		if got, err := root.NPM([]byte(s)); got != nil || err != nil {
			t.Error(s, got, err)
		}
	}
	if _, err := root.NPM([]byte(`{"attestations":[{"predicateType":"https://slsa.dev/provenance/v1"}]}`)); !errors.Is(err, provenance.ErrUnknown) {
		t.Error(err)
	}
	for _, s := range []string{"", "[]", "<html>"} {
		if _, err := root.NPM([]byte(s)); err == nil {
			t.Errorf("%q", s)
		}
	}
}
