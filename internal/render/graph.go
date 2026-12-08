package render

import (
	"fmt"
	"io"
	"strings"

	"github.com/DenisTime/certgraph/internal/analyze"
	"github.com/DenisTime/certgraph/internal/inventory"
)

var sevColor = map[analyze.Severity]string{
	analyze.Critical: "#d62728",
	analyze.High:     "#ff7f0e",
	analyze.Medium:   "#e6b800",
}

// DOT prints a Graphviz graph: certificates (boxes for CAs), consumers, and
// "signed by" / "trusts" edges. Certificates are colored by their worst finding.
func DOT(w io.Writer, r Report) {
	g := r.Graph
	sev := worst(r.Findings)
	fmt.Fprintln(w, "digraph certgraph {")
	fmt.Fprintln(w, `  rankdir=BT; node [fontname="Helvetica", fontsize=10]; edge [fontname="Helvetica", fontsize=9];`)
	for _, c := range g.Certs() {
		shape := "ellipse"
		if c.IsCA() {
			shape = "box"
		}
		attrs := fmt.Sprintf(`shape=%s, label="%s\n%s · %s\nexpires %s"`, shape, esc(c.Name()), certKind(g, c),
			describeKey(c).Name, c.X509.NotAfter.Format("2006-01-02"))
		if col, ok := sevColor[sev[c.ID]]; ok {
			attrs += fmt.Sprintf(`, style=filled, fillcolor="%s"`, col)
		}
		fmt.Fprintf(w, "  %q [%s];\n", "c_"+c.ShortID(), attrs)
	}
	for i, c := range g.Consumers() {
		fmt.Fprintf(w, "  %q [shape=component, label=\"%s\\n%s\"];\n", fmt.Sprintf("u_%d", i), esc(c.Kind), esc(consumerLabel(c)))
		for _, t := range g.TrustedCerts(c) {
			fmt.Fprintf(w, "  %q -> %q [style=dashed, label=\"trusts\"];\n", fmt.Sprintf("u_%d", i), "c_"+t.ShortID())
		}
	}
	for _, c := range g.Certs() {
		for _, l := range g.Issuers(c) {
			label := "signed by"
			if l.InsecureSignature {
				label = "signed by (SHA-1)"
			}
			fmt.Fprintf(w, "  %q -> %q [label=%q];\n", "c_"+c.ShortID(), "c_"+l.Issuer.ShortID(), label)
		}
	}
	fmt.Fprintln(w, "}")
}

// Mermaid prints the same graph as a Mermaid flowchart, which GitHub renders
// inline in Markdown.
func Mermaid(w io.Writer, r Report) {
	g := r.Graph
	sev := worst(r.Findings)
	fmt.Fprintln(w, "flowchart BT")
	for _, c := range g.Certs() {
		open, close := "([", "])"
		if c.IsCA() {
			open, close = "[", "]"
		}
		fmt.Fprintf(w, "  c_%s%s\"%s<br/><small>%s · %s · %s</small>\"%s\n", c.ShortID(), open, mmEsc(c.Name()),
			certKind(g, c), describeKey(c).Name, c.X509.NotAfter.Format("2006-01-02"), close)
		if s, ok := sev[c.ID]; ok && s >= analyze.Medium {
			fmt.Fprintf(w, "  class c_%s %s\n", c.ShortID(), s)
		}
	}
	for i, c := range g.Consumers() {
		fmt.Fprintf(w, "  u_%d[/\"%s<br/><small>%s</small>\"/]\n", i, mmEsc(c.Kind), mmEsc(consumerLabel(c)))
		for _, t := range g.TrustedCerts(c) {
			fmt.Fprintf(w, "  u_%d -. trusts .-> c_%s\n", i, t.ShortID())
		}
	}
	for _, c := range g.Certs() {
		for _, l := range g.Issuers(c) {
			fmt.Fprintf(w, "  c_%s -- signed by --> c_%s\n", c.ShortID(), l.Issuer.ShortID())
		}
	}
	for _, s := range []analyze.Severity{analyze.Critical, analyze.High, analyze.Medium} {
		fmt.Fprintf(w, "  classDef %s fill:%s,color:#fff\n", s, sevColor[s])
	}
}

func consumerLabel(c *inventory.Consumer) string {
	s := c.Name
	if c.Namespace != "" {
		s = c.Namespace + "/" + s
	}
	if c.Detail != "" {
		s += " (" + c.Detail + ")"
	}
	return s
}

// esc makes a DOT quoted-string label: control characters become visible
// escapes first (clean), then backslashes and quotes are escaped.
func esc(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(clean(s))
}

// mmEsc makes a Mermaid label. Labels are rendered as HTML and the syntax is
// line-based, so control characters are neutralised (a newline would start a
// new Mermaid statement) and the characters that matter to HTML and Mermaid
// become numeric entity codes. The replacer works in one pass, so the "#" in
// the codes it emits is never re-escaped.
func mmEsc(s string) string {
	return strings.NewReplacer(`#`, "#35;", `"`, "#34;", `&`, "#38;", `<`, "#60;", `>`, "#62;").Replace(clean(s))
}
