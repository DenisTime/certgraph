package inventory_test

import (
	"crypto/x509"
	"testing"

	"github.com/DenisTime/certgraph/internal/inventory"
	"github.com/DenisTime/certgraph/internal/pkitest"
)

// Go's CheckSignatureFrom rejects SHA-1. The graph must still link a SHA-1
// child to its issuer (and mark the link insecure) instead of losing the edge.
func TestSHA1ChildStillLinks(t *testing.T) {
	ca := pkitest.Root(t, "legacy-ca", pkitest.Opts{RSABits: 2048})
	child := ca.Issue(t, "legacy-leaf", pkitest.Opts{SigAlg: x509.SHA1WithRSA})
	if child.Cert.SignatureAlgorithm != x509.SHA1WithRSA {
		t.Fatalf("fixture not SHA-1: %s", child.Cert.SignatureAlgorithm)
	}
	g := inventory.Build(&inventory.Snapshot{Observations: []inventory.Observation{obs("s", ca.Cert, child.Cert)}})
	links := g.Issuers(g.Cert(inventory.Fingerprint(child.Cert)))
	if len(links) != 1 || !links[0].InsecureSignature {
		t.Fatalf("want one insecure link, got %+v", links)
	}
}
