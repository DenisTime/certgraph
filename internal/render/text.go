package render

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/DenisTime/certgraph/internal/analyze"
	"github.com/DenisTime/certgraph/internal/inventory"
)

// Text prints findings, the certificate tree and the trust table.
func Text(w io.Writer, r Report) {
	g := r.Graph
	certs := g.Certs()
	cas := 0
	for _, c := range certs {
		if c.IsCA() {
			cas++
		}
	}
	keys := countBy(certs, func(c *inventory.Cert) string { return describeKey(c).Name })
	fmt.Fprintf(w, "certgraph: %d certificates (%d CAs), %d trust consumers, scanned %s\n",
		len(certs), cas, len(g.Consumers()), r.Now.UTC().Format("2006-01-02 15:04 MST"))
	if len(keys) > 0 {
		vulnerable := 0
		for _, c := range certs {
			if quantumVulnerable(describeKey(c)) {
				vulnerable++
			}
		}
		fmt.Fprintf(w, "keys: %s (%d of %d quantum-vulnerable)\n", strings.Join(keys, ", "), vulnerable, len(certs))
	}

	section(w, "FINDINGS")
	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "  none")
	}
	indent := strings.Repeat(" ", 2+8+1+26+1)
	for _, f := range r.Findings {
		lines := wrap(clean(f.Message), 84)
		fmt.Fprintf(w, "  %-8s %-26s %s\n", f.Severity, f.Code, lines[0])
		for _, l := range lines[1:] {
			fmt.Fprintf(w, "%s%s\n", indent, l)
		}
	}

	section(w, "CERTIFICATES")
	sev := worst(r.Findings)
	for _, root := range g.Roots() {
		printTree(w, g, root, "", "", map[string]bool{}, sev, r.Now)
	}

	section(w, "TRUST")
	consumers := g.Consumers()
	if len(consumers) == 0 {
		fmt.Fprintln(w, "  no consumers found")
	}
	for _, c := range consumers {
		var trusted []string
		for _, t := range g.TrustedCerts(c) {
			trusted = append(trusted, fmt.Sprintf("%s [%s]", name(t), t.ShortID()))
		}
		switch {
		case c.SkipsVerification:
			trusted = []string{"(TLS verification disabled)"}
		case c.UsesSystemRoots:
			trusted = []string{"(system roots)"}
		}
		fmt.Fprintf(w, "  %s\n      trusts %s\n", clean(c.String()), strings.Join(trusted, ", "))
	}

	if len(r.Warnings) > 0 {
		section(w, "WARNINGS (partial scan)")
		for _, warn := range r.Warnings {
			fmt.Fprintf(w, "  %s\n", clean(warn))
		}
	}
}

func section(w io.Writer, title string) { fmt.Fprintf(w, "\n%s\n", title) }

// printTree walks issuer -> children. A certificate with two issuers (a
// cross-sign) appears under both; the path guard stops cross-sign loops.
func printTree(w io.Writer, g *inventory.Graph, c *inventory.Cert, first, rest string, onPath map[string]bool, sev map[string]analyze.Severity, now time.Time) {
	if onPath[c.ID] {
		fmt.Fprintf(w, "%s%s (cycle via cross-sign)\n", first, name(c))
		return
	}
	onPath[c.ID] = true
	defer delete(onPath, c.ID)

	mark := ""
	if s, ok := sev[c.ID]; ok && s >= analyze.Medium {
		mark = "  ⚠ " + s.String()
	}
	issuer := ""
	if len(g.Issuers(c)) == 0 && !c.SelfSigned() {
		issuer = fmt.Sprintf(" · issuer not in cluster: %q", c.X509.Issuer.CommonName)
	}
	fmt.Fprintf(w, "%s%s  [%s · %s · %s · %s]%s%s\n", first, name(c), certKind(g, c), describeKey(c).Name,
		expiry(c, now), c.ShortID(), issuer, mark)
	if locs := summarizeLocations(c.Locations, 3); locs != "" {
		fmt.Fprintf(w, "%s    in %s\n", rest, locs)
	}
	kids := g.Children(c)
	for i, k := range kids {
		if i == len(kids)-1 {
			printTree(w, g, k, rest+"└─ ", rest+"   ", onPath, sev, now)
		} else {
			printTree(w, g, k, rest+"├─ ", rest+"│  ", onPath, sev, now)
		}
	}
}

func expiry(c *inventory.Cert, now time.Time) string {
	na := c.X509.NotAfter
	d := int(na.Sub(now).Hours() / 24)
	if d < 0 {
		return fmt.Sprintf("EXPIRED %s", na.Format(time.DateOnly))
	}
	return fmt.Sprintf("expires %s (%dd)", na.Format(time.DateOnly), d)
}

// ImpactText prints what rotating one certificate would affect.
func ImpactText(w io.Writer, g *inventory.Graph, imp inventory.Impact, now time.Time) {
	t := imp.Target
	fmt.Fprintf(w, "Rotating %q [%s · %s · %s]\n", t.Name(), certKind(g, t), t.ShortID(), expiry(t, now))

	section(w, fmt.Sprintf("Copies of it to replace (%d)", len(t.Locations)))
	for _, l := range t.Locations {
		fmt.Fprintf(w, "  %s\n", clean(l.String()))
	}

	section(w, fmt.Sprintf("Must be re-issued: no other issuer left (%d)", len(imp.Reissue)))
	for _, c := range imp.Reissue {
		fmt.Fprintf(w, "  %s [%s · %s]\n      in %s\n", name(c), certKind(g, c), c.ShortID(), summarizeLocations(c.Locations, 3))
	}

	if len(imp.Survivors) > 0 {
		section(w, fmt.Sprintf("Keep validating through another issuer (%d)", len(imp.Survivors)))
		for _, s := range imp.Survivors {
			var via []string
			for _, v := range s.Via {
				via = append(via, fmt.Sprintf("%s [%s]", name(v), v.ShortID()))
			}
			fmt.Fprintf(w, "  %s [%s] via %s\n", name(s.Cert), s.Cert.ShortID(), strings.Join(via, ", "))
		}
		fmt.Fprintln(w, "  (true only for clients that trust that other path)")
	}

	section(w, fmt.Sprintf("CA bundles to update (%d)", len(imp.Rebundle)))
	for _, c := range imp.Rebundle {
		fmt.Fprintf(w, "  %s\n", clean(c.String()))
	}
}

// wrap splits s into lines of at most width runes, breaking at spaces.
func wrap(s string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		switch {
		case line == "":
			line = word
		case len([]rune(line))+1+len([]rune(word)) <= width:
			line += " " + word
		default:
			lines = append(lines, line)
			line = word
		}
	}
	return append(lines, line)
}
