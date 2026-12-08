package inventory_test

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/DenisTime/certgraph/internal/inventory"
	"github.com/DenisTime/certgraph/internal/pkitest"
)

func obs(name string, certs ...*x509.Certificate) inventory.Observation {
	return inventory.Observation{Certs: certs, Location: inventory.Location{Kind: "Secret", Namespace: "ns", Name: name, Key: "tls.crt"}}
}

func names(cs []*inventory.Cert) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Name())
	}
	return out
}

func TestBuildDedupesAndLinksBySignature(t *testing.T) {
	root := pkitest.Root(t, "root", pkitest.Opts{})
	inter := root.Issue(t, "inter", pkitest.Opts{IsCA: true})
	leaf := inter.Issue(t, "leaf", pkitest.Opts{})

	g := inventory.Build(&inventory.Snapshot{Observations: []inventory.Observation{
		obs("a", leaf.Cert, inter.Cert),
		obs("b", inter.Cert, root.Cert),
	}})

	if n := len(g.Certs()); n != 3 {
		t.Fatalf("want 3 unique certs, got %d", n)
	}
	in := g.Cert(inventory.Fingerprint(inter.Cert))
	if len(in.Locations) != 2 {
		t.Errorf("intermediate found in 2 secrets, got %d locations", len(in.Locations))
	}
	if got := names(g.Children(in)); len(got) != 1 || got[0] != "leaf" {
		t.Errorf("children of inter = %v, want [leaf]", got)
	}
	if got := names(g.Roots()); len(got) != 1 || got[0] != "root" {
		t.Errorf("roots = %v, want [root]", got)
	}
}

// Two CAs with the same name but different keys: the child must link only to
// the one whose key actually signed it.
func TestSameNameDifferentKeyIsNotAnIssuer(t *testing.T) {
	real := pkitest.Root(t, "ca", pkitest.Opts{})
	impostor := pkitest.Root(t, "ca", pkitest.Opts{})
	leaf := real.Issue(t, "leaf", pkitest.Opts{})
	// Clear the key IDs so the AKID/SKID shortcut cannot help: only the signature decides.
	leaf.Cert.AuthorityKeyId = nil

	g := inventory.Build(&inventory.Snapshot{Observations: []inventory.Observation{
		obs("x", leaf.Cert, impostor.Cert, real.Cert),
	}})
	links := g.Issuers(g.Cert(inventory.Fingerprint(leaf.Cert)))
	if len(links) != 1 || links[0].Issuer.ID != inventory.Fingerprint(real.Cert) {
		t.Fatalf("want exactly the real CA as issuer, got %d links", len(links))
	}
}

func TestImpactReissueAndSurvivors(t *testing.T) {
	old := pkitest.Root(t, "cluster-ca", pkitest.Opts{})
	// Same subject and same key, new validity: a "renewed" CA. Children of the
	// old one also verify against it, so they survive rotating the old cert.
	renewed := pkitest.Root(t, "cluster-ca", pkitest.Opts{Key: old.Key, NotAfter: pkitest.Now.Add(10 * 365 * 24 * time.Hour)})
	other := pkitest.Root(t, "other-ca", pkitest.Opts{})
	inter := other.Issue(t, "other-inter", pkitest.Opts{IsCA: true})
	leaf1 := old.Issue(t, "svc-a", pkitest.Opts{})
	leaf2 := inter.Issue(t, "svc-b", pkitest.Opts{})

	webhook := &inventory.Consumer{Kind: "ValidatingWebhookConfiguration", Name: "wh", Detail: "a.example"}
	g := inventory.Build(&inventory.Snapshot{Observations: []inventory.Observation{
		obs("s", old.Cert, renewed.Cert, other.Cert, inter.Cert, leaf1.Cert, leaf2.Cert),
		{Certs: []*x509.Certificate{other.Cert}, Location: inventory.Location{Kind: "ValidatingWebhookConfiguration", Name: "wh"}, Consumer: webhook},
	}})

	// Rotating other-ca: the intermediate and its leaf must be re-issued.
	imp := g.ImpactOf(g.Cert(inventory.Fingerprint(other.Cert)))
	if got := names(imp.Reissue); len(got) != 2 || got[0] != "other-inter" || got[1] != "svc-b" {
		t.Errorf("reissue = %v, want [other-inter svc-b]", got)
	}
	if len(imp.Rebundle) != 1 || imp.Rebundle[0].Key() != webhook.Key() {
		t.Errorf("rebundle = %v, want the webhook", imp.Rebundle)
	}

	// Rotating the old cluster CA: svc-a also chains to the renewed CA.
	imp = g.ImpactOf(g.Cert(inventory.Fingerprint(old.Cert)))
	if len(imp.Reissue) != 0 {
		t.Errorf("reissue = %v, want none", names(imp.Reissue))
	}
	if len(imp.Survivors) != 1 || imp.Survivors[0].Cert.Name() != "svc-a" {
		t.Fatalf("survivors = %v, want [svc-a]", imp.Survivors)
	}
}

func TestFind(t *testing.T) {
	a := pkitest.Root(t, "alpha-ca", pkitest.Opts{})
	b := pkitest.Root(t, "beta-ca", pkitest.Opts{})
	g := inventory.Build(&inventory.Snapshot{Observations: []inventory.Observation{obs("s", a.Cert, b.Cert)}})

	if c, err := g.Find("ALPHA"); err != nil || c.Name() != "alpha-ca" {
		t.Errorf("Find(ALPHA) = %v, %v", c, err)
	}
	if c, err := g.Find(inventory.Fingerprint(b.Cert)[:10]); err != nil || c.Name() != "beta-ca" {
		t.Errorf("Find(prefix) = %v, %v", c, err)
	}
	// An exact common name beats a substring match ("alpha-ca" is also in "alpha-ca-2").
	c2 := pkitest.Root(t, "alpha-ca-2", pkitest.Opts{})
	g2 := inventory.Build(&inventory.Snapshot{Observations: []inventory.Observation{obs("s", a.Cert, c2.Cert)}})
	if c, err := g2.Find("alpha-ca"); err != nil || c.Name() != "alpha-ca" {
		t.Errorf("Find(exact CN) = %v, %v", c, err)
	}
	if _, err := g.Find("-ca"); err == nil {
		t.Error("ambiguous query should fail")
	}
}
