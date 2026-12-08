package inventory

import (
	"fmt"
	"strings"
)

// Impact is what rotating (or losing) one certificate would affect.
type Impact struct {
	Target *Cert
	// Reissue lists certificates whose every verified issuer is the target or
	// another certificate in this list. They stop validating and must be
	// re-issued.
	Reissue []*Cert
	// Survivors are signed by an affected certificate but also chain to an
	// issuer outside the affected set (a cross-sign, or a CA re-issued with
	// the same key). They keep validating as long as consumers trust that path.
	Survivors []Survivor
	// Rebundle lists consumers whose CA bundle contains an affected certificate;
	// their bundle must be updated.
	Rebundle []*Consumer
}

// Survivor is a certificate that keeps another valid issuer.
type Survivor struct {
	Cert *Cert
	Via  []*Cert // the unaffected issuers
}

// ImpactOf computes the impact of rotating target. It iterates to a fixed
// point, because a certificate with two issuers may only lose its second
// one further down the walk.
func (g *Graph) ImpactOf(target *Cert) Impact {
	affected := map[string]bool{target.ID: true}
	for changed := true; changed; {
		changed = false
		for _, id := range g.order {
			if affected[id] {
				continue
			}
			links := g.issuers[id]
			if len(links) == 0 {
				continue
			}
			all := true
			for _, l := range links {
				if !affected[l.Issuer.ID] {
					all = false
					break
				}
			}
			if all {
				affected[id] = true
				changed = true
			}
		}
	}

	imp := Impact{Target: target}
	seenConsumer := map[string]bool{}
	for _, id := range g.order {
		c := g.certs[id]
		if affected[id] {
			if id != target.ID {
				imp.Reissue = append(imp.Reissue, c)
			}
			for _, t := range c.TrustedBy {
				if !seenConsumer[t.Key()] {
					seenConsumer[t.Key()] = true
					imp.Rebundle = append(imp.Rebundle, t)
				}
			}
			continue
		}
		var via []*Cert
		touched := false
		for _, l := range g.issuers[id] {
			if affected[l.Issuer.ID] {
				touched = true
			} else {
				via = append(via, l.Issuer)
			}
		}
		if touched {
			imp.Survivors = append(imp.Survivors, Survivor{Cert: c, Via: via})
		}
	}
	return imp
}

// Find resolves a user query to exactly one certificate. In order of
// preference: a fingerprint prefix (at least 6 hex characters), an exact
// common name, or a case-insensitive substring of the subject.
func (g *Graph) Find(query string) (*Cert, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	q = strings.ReplaceAll(q, ":", "")
	if q == "" {
		return nil, fmt.Errorf("empty query")
	}
	var byID, byCN, bySubject []*Cert
	for _, id := range g.order {
		c := g.certs[id]
		if len(q) >= 6 && strings.HasPrefix(id, q) {
			byID = append(byID, c)
		}
		if strings.EqualFold(c.X509.Subject.CommonName, strings.TrimSpace(query)) {
			byCN = append(byCN, c)
		}
		if strings.Contains(strings.ToLower(c.X509.Subject.String()), strings.ToLower(strings.TrimSpace(query))) {
			bySubject = append(bySubject, c)
		}
	}
	matches := byID
	if len(matches) == 0 {
		matches = byCN
	}
	if len(matches) == 0 {
		matches = bySubject
	}
	switch len(matches) {
	case 0:
		return nil, fmt.Errorf("no certificate matches %q", query)
	case 1:
		return matches[0], nil
	default:
		var b strings.Builder
		fmt.Fprintf(&b, "%q matches %d certificates, use a fingerprint prefix:", query, len(matches))
		for _, c := range matches {
			fmt.Fprintf(&b, "\n  %s  %s", c.ShortID(), c.X509.Subject)
		}
		return nil, fmt.Errorf("%s", b.String())
	}
}
