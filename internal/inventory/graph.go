package inventory

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"sort"
)

// Cert is one unique certificate (by SHA-256 of its DER encoding), with every
// place it was found and every consumer that trusts it.
type Cert struct {
	ID        string // hex SHA-256 fingerprint of the DER bytes
	X509      *x509.Certificate
	Locations []Location
	TrustedBy []*Consumer
}

// ShortID is the first 12 hex characters of the fingerprint, enough to tell
// certificates apart in a report.
func (c *Cert) ShortID() string { return c.ID[:12] }

// Name is a human label: the subject CN, or the whole subject if there is no CN.
func (c *Cert) Name() string {
	if cn := c.X509.Subject.CommonName; cn != "" {
		return cn
	}
	if s := c.X509.Subject.String(); s != "" {
		return s
	}
	if len(c.X509.DNSNames) > 0 {
		return c.X509.DNSNames[0]
	}
	return "(empty subject)"
}

// IsCA reports whether the certificate may sign other certificates.
func (c *Cert) IsCA() bool { return IsCACert(c.X509) }

// IsCACert reports whether x has a valid basic constraints extension with cA set.
func IsCACert(x *x509.Certificate) bool { return x.BasicConstraintsValid && x.IsCA }

// SelfSigned reports whether the certificate is signed by its own key.
func (c *Cert) SelfSigned() bool {
	if !bytes.Equal(c.X509.RawIssuer, c.X509.RawSubject) {
		return false
	}
	return c.X509.CheckSignature(c.X509.SignatureAlgorithm, c.X509.RawTBSCertificate, c.X509.Signature) == nil
}

// IssuerLink is a "signed by" edge.
type IssuerLink struct {
	Issuer *Cert
	// InsecureSignature is true when the signature only verified because SHA-1
	// was allowed. Go's CheckSignatureFrom rejects SHA-1, so without this
	// fallback the child would look like it had no issuer at all.
	InsecureSignature bool
}

// Graph links certificates to their issuers and to the consumers that trust them.
type Graph struct {
	certs     map[string]*Cert
	order     []string // insertion order, for stable output
	consumers map[string]*Consumer
	issuers   map[string][]IssuerLink // child ID -> issuers
	children  map[string][]*Cert      // issuer ID -> children
}

// Fingerprint returns the hex SHA-256 of a certificate's DER encoding.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// Build turns a snapshot's observations into a graph. A certificate found in
// several places becomes one node with several locations.
func Build(s *Snapshot) *Graph {
	g := &Graph{
		certs:     map[string]*Cert{},
		consumers: map[string]*Consumer{},
		issuers:   map[string][]IssuerLink{},
		children:  map[string][]*Cert{},
	}
	for _, o := range s.Observations {
		var consumer *Consumer
		if o.Consumer != nil {
			consumer = g.addConsumer(o.Consumer)
		}
		for _, x := range o.Certs {
			c := g.add(x)
			c.Locations = appendLocation(c.Locations, o.Location)
			if consumer != nil && !containsConsumer(c.TrustedBy, consumer) {
				c.TrustedBy = append(c.TrustedBy, consumer)
			}
		}
	}
	for _, b := range s.Bindings {
		g.addConsumer(b.Consumer)
		for _, sc := range b.Candidates {
			for _, x := range sc.Chain {
				c := g.add(x)
				c.Locations = appendLocation(c.Locations, sc.Location)
			}
		}
	}
	g.link()
	return g
}

func (g *Graph) add(x *x509.Certificate) *Cert {
	id := Fingerprint(x)
	if c, ok := g.certs[id]; ok {
		return c
	}
	c := &Cert{ID: id, X509: x}
	g.certs[id] = c
	g.order = append(g.order, id)
	return c
}

func (g *Graph) addConsumer(c *Consumer) *Consumer {
	if have, ok := g.consumers[c.Key()]; ok {
		return have
	}
	g.consumers[c.Key()] = c
	return c
}

// link finds every "signed by" edge. A candidate issuer must have the child's
// issuer name as its subject, must be allowed to sign certificates, and must
// actually verify the child's signature. Names alone are not enough: a
// re-keyed CA keeps its name, and so does an attacker's CA.
func (g *Graph) link() {
	bySubject := map[string][]*Cert{}
	for _, id := range g.order {
		c := g.certs[id]
		bySubject[string(c.X509.RawSubject)] = append(bySubject[string(c.X509.RawSubject)], c)
	}
	for _, id := range g.order {
		child := g.certs[id]
		// A self-signed certificate is a root. Without this check, two
		// self-signed certs with the same name and key (a CA renewed with the
		// same key) would each "verify" the other and form a cycle.
		if child.SelfSigned() {
			continue
		}
		for _, parent := range bySubject[string(child.X509.RawIssuer)] {
			if parent.ID == child.ID {
				continue // self-signed: not an edge
			}
			if len(child.X509.AuthorityKeyId) > 0 && len(parent.X509.SubjectKeyId) > 0 &&
				!bytes.Equal(child.X509.AuthorityKeyId, parent.X509.SubjectKeyId) {
				continue
			}
			link, ok := verifyLink(child.X509, parent)
			if !ok {
				continue
			}
			g.issuers[child.ID] = append(g.issuers[child.ID], link)
			g.children[parent.ID] = append(g.children[parent.ID], child)
		}
	}
}

func verifyLink(child *x509.Certificate, parent *Cert) (IssuerLink, bool) {
	err := child.CheckSignatureFrom(parent.X509)
	if err == nil {
		return IssuerLink{Issuer: parent}, true
	}
	var insecure x509.InsecureAlgorithmError
	if !errors.As(err, &insecure) {
		return IssuerLink{}, false
	}
	// CheckSignatureFrom refuses SHA-1. Re-check with the low-level call that
	// still accepts it, after applying the same CA constraints ourselves.
	p := parent.X509
	if p.Version == 3 && !p.BasicConstraintsValid || p.BasicConstraintsValid && !p.IsCA {
		return IssuerLink{}, false
	}
	if p.KeyUsage != 0 && p.KeyUsage&x509.KeyUsageCertSign == 0 {
		return IssuerLink{}, false
	}
	if p.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature) != nil {
		return IssuerLink{}, false
	}
	return IssuerLink{Issuer: parent, InsecureSignature: true}, true
}

// Certs returns every certificate in the order it was first seen.
func (g *Graph) Certs() []*Cert {
	out := make([]*Cert, 0, len(g.order))
	for _, id := range g.order {
		out = append(out, g.certs[id])
	}
	return out
}

// Cert returns a certificate by full ID.
func (g *Graph) Cert(id string) *Cert { return g.certs[id] }

// Consumers returns every consumer, sorted by key.
func (g *Graph) Consumers() []*Consumer {
	out := make([]*Consumer, 0, len(g.consumers))
	for _, c := range g.consumers {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out
}

// Issuers returns the verified "signed by" links of a certificate.
func (g *Graph) Issuers(c *Cert) []IssuerLink { return g.issuers[c.ID] }

// Children returns the certificates that a CA verifiably signed.
func (g *Graph) Children(c *Cert) []*Cert { return g.children[c.ID] }

// TrustedCerts returns the certificates in a consumer's CA bundle.
func (g *Graph) TrustedCerts(consumer *Consumer) []*Cert {
	var out []*Cert
	for _, id := range g.order {
		c := g.certs[id]
		for _, t := range c.TrustedBy {
			if t.Key() == consumer.Key() {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

// Roots returns the certificates with no issuer in the inventory: self-signed
// roots, and certificates whose issuer lives outside the cluster.
func (g *Graph) Roots() []*Cert {
	var out []*Cert
	for _, id := range g.order {
		if len(g.issuers[id]) == 0 {
			out = append(out, g.certs[id])
		}
	}
	return out
}

func appendLocation(ls []Location, l Location) []Location {
	for i, have := range ls {
		if have.Kind == l.Kind && have.Namespace == l.Namespace && have.Name == l.Name && have.Key == l.Key {
			ls[i].HasPrivateKey = have.HasPrivateKey || l.HasPrivateKey
			return ls
		}
	}
	return append(ls, l)
}

func containsConsumer(cs []*Consumer, c *Consumer) bool {
	for _, have := range cs {
		if have.Key() == c.Key() {
			return true
		}
	}
	return false
}
