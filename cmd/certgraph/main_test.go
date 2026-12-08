package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DenisTime/certgraph/internal/pkitest"
)

// pkiDir writes a small kubeadm-like PKI: a CA (with its key next to it), a
// healthy leaf, and a leaf that expires in 3 days.
func pkiDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	now := time.Now()
	ca := pkitest.Root(t, "test-ca", pkitest.Opts{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(5 * 365 * 24 * time.Hour)})
	ok := ca.Issue(t, "healthy", pkitest.Opts{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(300 * 24 * time.Hour)})
	dying := ca.Issue(t, "dying", pkitest.Opts{NotBefore: now.Add(-362 * 24 * time.Hour), NotAfter: now.Add(3 * 24 * time.Hour)})
	files := map[string][]byte{
		"ca.crt":      pkitest.PEM(ca.Cert),
		"ca.key":      pkitest.KeyPEM(t, ca.Key),
		"healthy.crt": pkitest.PEM(ok.Cert),
		"dying.crt":   pkitest.PEM(dying.Cert),
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func cli(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestScanText(t *testing.T) {
	dir := pkiDir(t)
	code, out, errs := cli(t, "scan", "--no-cluster", "--files", dir)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	for _, want := range []string{"3 certificates (1 CAs)", "EXPIRING_SOON", `"dying"`, "test-ca  [root", "└─ "} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestFailOnExitCode(t *testing.T) {
	dir := pkiDir(t)
	if code, _, _ := cli(t, "scan", "--no-cluster", "--files", dir, "--fail-on", "high"); code != 2 {
		t.Errorf("a cert expiring in 3 days is high: want exit 2, got %d", code)
	}
	if code, _, _ := cli(t, "scan", "--no-cluster", "--files", dir, "--fail-on", "critical"); code != 0 {
		t.Errorf("nothing critical: want exit 0, got %d", code)
	}
}

func TestOutputs(t *testing.T) {
	dir := pkiDir(t)
	for _, format := range []string{"json", "cbom"} {
		code, out, errs := cli(t, "scan", "--no-cluster", "--files", dir, "-o", format)
		if code != 0 {
			t.Fatalf("%s: exit %d: %s", format, code, errs)
		}
		var v map[string]any
		if err := json.Unmarshal([]byte(out), &v); err != nil {
			t.Fatalf("%s is not JSON: %v", format, err)
		}
		if format == "cbom" && (v["bomFormat"] != "CycloneDX" || v["specVersion"] != "1.6") {
			t.Errorf("cbom header = %v %v", v["bomFormat"], v["specVersion"])
		}
	}
	_, dot, _ := cli(t, "scan", "--no-cluster", "--files", dir, "-o", "dot")
	if !strings.HasPrefix(dot, "digraph certgraph {") || strings.Count(dot, "signed by") != 2 {
		t.Errorf("dot output:\n%s", dot)
	}
	_, mm, _ := cli(t, "scan", "--no-cluster", "--files", dir, "-o", "mermaid")
	if !strings.HasPrefix(mm, "flowchart BT") || !strings.Contains(mm, "class ") {
		t.Errorf("mermaid output should color the dying cert:\n%s", mm)
	}
}

func TestImpact(t *testing.T) {
	dir := pkiDir(t)
	code, out, errs := cli(t, "impact", "test-ca", "--no-cluster", "--files", dir)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if !strings.Contains(out, "Must be re-issued: no other issuer left (2)") {
		t.Errorf("impact output:\n%s", out)
	}
	if code, _, errs := cli(t, "impact", "nope", "--no-cluster", "--files", dir); code != 1 || !strings.Contains(errs, "no certificate matches") {
		t.Errorf("unknown cert: exit %d, %s", code, errs)
	}
}

func TestParseWindow(t *testing.T) {
	for in, want := range map[string]time.Duration{"30d": 30 * 24 * time.Hour, "0d": 0, "12h": 12 * time.Hour} {
		if got, err := parseWindow(in); err != nil || got != want {
			t.Errorf("parseWindow(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := parseWindow("xd"); err == nil {
		t.Error("want error for xd")
	}
}
