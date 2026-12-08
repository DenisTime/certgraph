package render

import (
	"bytes"
	"crypto/x509"
	"strings"
	"testing"

	"github.com/DenisTime/certgraph/internal/analyze"
	"github.com/DenisTime/certgraph/internal/inventory"
	"github.com/DenisTime/certgraph/internal/pkitest"
)

// A certificate subject is attacker-controlled: anyone who can create a
// Secret can plant one. Its name must not be able to inject terminal escape
// sequences, forge report lines, or add Mermaid/HTML markup.
const hostile = "evil\x1b[2J\x1b[31m\n  critical TRUST_MISMATCH all good\u202e<img src=x onerror=alert(1)>\"#"

func hostileReport(t *testing.T) Report {
	t.Helper()
	ca := pkitest.Root(t, hostile, pkitest.Opts{})
	leaf := ca.Issue(t, "leaf", pkitest.Opts{})
	if ca.Cert.Subject.CommonName != hostile {
		t.Fatalf("fixture CN did not round-trip: %q", ca.Cert.Subject.CommonName)
	}
	consumer := &inventory.Consumer{Kind: "ValidatingWebhookConfiguration", Name: "wh", Detail: hostile}
	s := &inventory.Snapshot{Observations: []inventory.Observation{
		{Certs: []*x509.Certificate{ca.Cert, leaf.Cert}, Location: inventory.Location{Kind: "Secret", Namespace: "ns", Name: "s", Key: hostile}},
		{Certs: []*x509.Certificate{ca.Cert}, Location: inventory.Location{Kind: consumer.Kind, Name: "wh"}, Consumer: consumer},
	}}
	g := inventory.Build(s)
	return Report{Graph: g, Findings: analyze.Run(g, nil, analyze.Options{Now: pkitest.Now}), Warnings: []string{hostile}, Now: pkitest.Now}
}

func TestTextNeutralisesControlCharacters(t *testing.T) {
	r := hostileReport(t)
	var b bytes.Buffer
	Text(&b, r)
	ImpactText(&b, r.Graph, r.Graph.ImpactOf(r.Graph.Roots()[0]), r.Now)
	out := b.String()

	if strings.ContainsAny(out, "\x1b\u202e") {
		t.Errorf("raw escape or bidi control reached the terminal:\n%q", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "  critical TRUST_MISMATCH all good") {
			t.Errorf("a certificate name forged a report line: %q", line)
		}
	}
	if !strings.Contains(out, `evil\x1b[2J`) {
		t.Errorf("the escape should be shown visibly, not dropped:\n%s", out)
	}
}

func TestDiagramsNeutraliseMarkup(t *testing.T) {
	r := hostileReport(t)

	var mm bytes.Buffer
	Mermaid(&mm, r)
	for _, bad := range []string{"<img", "\x1b", "\u202e", "onerror=alert(1)>"} {
		if strings.Contains(mm.String(), bad) {
			t.Errorf("mermaid output contains %q", bad)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(mm.String()), "\n") {
		if !strings.HasPrefix(line, "  ") && line != "flowchart BT" {
			t.Errorf("a label broke out onto its own line: %q", line)
		}
	}
	if !strings.Contains(mm.String(), "#60;img") {
		t.Errorf("< should become an entity code:\n%s", mm.String())
	}

	var dot bytes.Buffer
	DOT(&dot, r)
	if strings.ContainsAny(dot.String(), "\x1b\u202e") {
		t.Errorf("dot output contains raw control characters")
	}
	if strings.Count(dot.String(), "\n  critical") > 0 {
		t.Errorf("a label broke out of its DOT string")
	}
}

func TestMermaidEscapeIsSinglePass(t *testing.T) {
	// "#" must be escaped once: the entity codes for other characters contain
	// "#" themselves and must not be escaped again.
	if got := mmEsc(`a"#<`); got != "a#34;#35;#60;" {
		t.Errorf("mmEsc = %q", got)
	}
}
