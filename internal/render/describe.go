// Package render prints a scan as a tree, JSON, a graph (DOT/Mermaid) or a
// CycloneDX CBOM.
package render

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/DenisTime/certgraph/internal/analyze"
	"github.com/DenisTime/certgraph/internal/inventory"
)

// Report is everything a renderer needs.
type Report struct {
	Graph    *inventory.Graph
	Findings []analyze.Finding
	Warnings []string
	Now      time.Time
}

// keyAlg describes a public key: RSA-2048, ECDSA-P256, Ed25519.
type keyAlg struct {
	Name      string
	Family    string // RSA, ECDSA, Ed25519, other
	Bits      int
	Curve     string
	Classical int // NIST SP 800-57 classical security strength in bits (0 = unknown)
}

func describeKey(c *inventory.Cert) keyAlg {
	switch k := c.X509.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		return keyAlg{Name: fmt.Sprintf("RSA-%d", bits), Family: "RSA", Bits: bits, Classical: rsaStrength(bits)}
	case *ecdsa.PublicKey:
		p := k.Params()
		return keyAlg{Name: "ECDSA-" + strings.ReplaceAll(p.Name, "-", ""), Family: "ECDSA", Bits: p.BitSize, Curve: p.Name, Classical: p.BitSize / 2}
	case ed25519.PublicKey:
		return keyAlg{Name: "Ed25519", Family: "Ed25519", Bits: 256, Curve: "Curve25519", Classical: 128}
	}
	return keyAlg{Name: c.X509.PublicKeyAlgorithm.String(), Family: "other"}
}

// rsaStrength follows the NIST SP 800-57 Part 1 table: the strength an RSA
// modulus of at least this size provides.
func rsaStrength(bits int) int {
	switch {
	case bits >= 15360:
		return 256
	case bits >= 7680:
		return 192
	case bits >= 3072:
		return 128
	case bits >= 2048:
		return 112
	case bits >= 1024:
		return 80
	}
	return 0
}

func certKind(g *inventory.Graph, c *inventory.Cert) string {
	switch {
	case c.SelfSigned() && c.IsCA():
		return "root"
	case c.SelfSigned():
		return "self-signed"
	case c.IsCA():
		return "intermediate"
	}
	return "leaf"
}

// worst returns the highest severity finding per certificate ID.
func worst(fs []analyze.Finding) map[string]analyze.Severity {
	out := map[string]analyze.Severity{}
	for _, f := range fs {
		if f.Cert == nil {
			continue
		}
		if s, ok := out[f.Cert.ID]; !ok || f.Severity > s {
			out[f.Cert.ID] = f.Severity
		}
	}
	return out
}

// summarizeLocations shortens long location lists, e.g. kube-root-ca.crt
// copied into every namespace.
func summarizeLocations(ls []inventory.Location, max int) string {
	type group struct {
		label string
		n     int
	}
	var groups []group
	idx := map[string]int{}
	for _, l := range ls {
		label := l.String()
		if l.Kind == "ConfigMap" && l.Name == "kube-root-ca.crt" {
			label = "ConfigMap */kube-root-ca.crt"
		}
		if i, ok := idx[label]; ok {
			groups[i].n++
			continue
		}
		idx[label] = len(groups)
		groups = append(groups, group{label, 1})
	}
	var parts []string
	for i, gr := range groups {
		gr.label = clean(gr.label)
		if i == max {
			parts = append(parts, fmt.Sprintf("+%d more", len(groups)-max))
			break
		}
		if gr.n > 1 {
			parts = append(parts, fmt.Sprintf("%s ×%d", gr.label, gr.n))
		} else {
			parts = append(parts, gr.label)
		}
	}
	return strings.Join(parts, ", ")
}

func countBy[T any](xs []T, key func(T) string) []string {
	m := map[string]int{}
	for _, x := range xs {
		m[key(x)]++
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = fmt.Sprintf("%s ×%d", k, m[k])
	}
	return out
}

// quantumVulnerable reports whether a key falls to Shor's algorithm on a
// large enough quantum computer: every RSA and elliptic-curve key does.
func quantumVulnerable(k keyAlg) bool {
	switch k.Family {
	case "RSA", "ECDSA", "Ed25519":
		return true
	}
	return false
}

// clean makes text from certificates or cluster objects safe to print.
// Subjects, SANs and object names are attacker-influenced: anyone who can
// create a Secret can plant a certificate. Every non-printable rune (ANSI
// escapes, newlines, bidi overrides like U+202E) becomes a visible Go escape
// such as \x1b, so a crafted name cannot recolour the terminal, forge an extra
// "critical" line, or hide itself.
func clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
			continue
		}
		q := strconv.QuoteRune(r) // '\x1b'
		b.WriteString(q[1 : len(q)-1])
	}
	return b.String()
}

// name is the printable label of a certificate.
func name(c *inventory.Cert) string { return clean(c.Name()) }
