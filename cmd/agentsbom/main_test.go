package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

func TestRun(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "package.json"), []byte(`{"name":"evil\u001b[2J\u202e","version":"1"}`), 0o600)
	var out bytes.Buffer
	if err := run([]string{"--packages", d}, nil, &out, sbom.Env{Home: "/nohome"}); err != nil {
		t.Fatal(err)
	}
	if s := out.String(); !strings.Contains(s, "evil?[2J?@1") || strings.ContainsAny(s, "\x1b\u202e") {
		t.Fatalf("%q", s)
	}
	inv := `{"schema_version":"1","entities":[]}`
	if err := run([]string{"--inventory", "-", "--for", "x"}, strings.NewReader(inv), &out, sbom.Env{}); err == nil {
		t.Fatal("an unknown name must be an error")
	}
	if err := run(nil, nil, &out, sbom.Env{}); err != errUsage {
		t.Fatal(err)
	}
}
