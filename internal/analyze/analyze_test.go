package analyze_test

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/DenisTime/certgraph/internal/analyze"
	"github.com/DenisTime/certgraph/internal/inventory"
	"github.com/DenisTime/certgraph/internal/pkitest"
)

const day = 24 * time.Hour

var now = pkitest.Now

func run(t *testing.T, s *inventory.Snapshot) []analyze.Finding {
	t.Helper()
	return analyze.Run(inventory.Build(s), s.Bindings, analyze.Options{Now: now, WarnWithin: 30 * day})
}

func secret(name string, certs ...*x509.Certificate) inventory.Observation {
	return inventory.Observation{Certs: certs, Location: inventory.Location{Kind: "Secret", Namespace: "ns", Name: name, Key: "tls.crt"}}
}

// codes returns "CODE:subject" for each finding, to assert on.
func codes(fs []analyze.Finding) []string {
	var out []string
	for _, f := range fs {
		who := ""
		if f.Cert != nil {
			who = f.Cert.Name()
		} else if f.Consumer != nil {
			who = f.Consumer.Name
		}
		out = append(out, f.Code+":"+who)
	}
	return out
}

func has(t *testing.T, fs []analyze.Finding, want string) analyze.Finding {
	t.Helper()
	for i, c := range codes(fs) {
		if c == want {
			return fs[i]
		}
	}
	t.Fatalf("missing finding %s; got %v", want, codes(fs))
	return analyze.Finding{}
}

func hasNot(t *testing.T, fs []analyze.Finding, code string) {
	t.Helper()
	for _, c := range codes(fs) {
		if strings.HasPrefix(c, code+":") {
			t.Fatalf("unexpected finding %s; got %v", c, codes(fs))
		}
	}
}

func TestValidity(t *testing.T) {
	ca := pkitest.Root(t, "ca", pkitest.Opts{})
	expired := ca.Issue(t, "expired", pkitest.Opts{NotBefore: now.Add(-90 * day), NotAfter: now.Add(-3 * day)})
	// One-year certificates near the end of their life.
	soon := ca.Issue(t, "soon", pkitest.Opts{NotBefore: now.Add(-360 * day), NotAfter: now.Add(5 * day)})
	later := ca.Issue(t, "later", pkitest.Opts{NotBefore: now.Add(-345 * day), NotAfter: now.Add(20 * day)})
	future := ca.Issue(t, "future", pkitest.Opts{NotBefore: now.Add(day)})

	fs := run(t, &inventory.Snapshot{Observations: []inventory.Observation{secret("s", ca.Cert, expired.Cert, soon.Cert, later.Cert, future.Cert)}})

	if f := has(t, fs, "EXPIRED:expired"); f.Severity != analyze.High {
		t.Errorf("expired but unused: want high, got %s", f.Severity)
	}
	if f := has(t, fs, "EXPIRING_SOON:soon"); f.Severity != analyze.High {
		t.Errorf("5 days left: want high, got %s", f.Severity)
	}
	if f := has(t, fs, "EXPIRING_SOON:later"); f.Severity != analyze.Medium {
		t.Errorf("20 days left: want medium, got %s", f.Severity)
	}
	has(t, fs, "NOT_YET_VALID:future")
	if fs[0].Severity < fs[len(fs)-1].Severity {
		t.Error("findings must be sorted worst first")
	}

	// Short-lived certificates: 1-hour lifetime. With 50 minutes left it is
	// healthy (renewal happens at ~2/3); with 10 minutes left renewal failed.
	fresh := ca.Issue(t, "fresh-1h", pkitest.Opts{NotBefore: now.Add(-10 * time.Minute), NotAfter: now.Add(50 * time.Minute)})
	stale := ca.Issue(t, "stale-1h", pkitest.Opts{NotBefore: now.Add(-50 * time.Minute), NotAfter: now.Add(10 * time.Minute)})
	fs = run(t, &inventory.Snapshot{Observations: []inventory.Observation{secret("s", ca.Cert, fresh.Cert, stale.Cert)}})
	hasNot(t, fs, "EXPIRING_SOON:fresh-1h")
	if f := has(t, fs, "EXPIRING_SOON:stale-1h"); !strings.Contains(f.Message, "renewal") {
		t.Errorf("message should explain the renewal threshold: %q", f.Message)
	}
}

func TestOutlivesIssuer(t *testing.T) {
	ca := pkitest.Root(t, "short-ca", pkitest.Opts{NotAfter: now.Add(100 * day)})
	leaf := ca.Issue(t, "long-leaf", pkitest.Opts{NotAfter: now.Add(400 * day)})

	fs := run(t, &inventory.Snapshot{Observations: []inventory.Observation{secret("s", ca.Cert, leaf.Cert)}})
	has(t, fs, "OUTLIVES_ISSUER:long-leaf")

	// Once a renewed CA with the same key and a longer life is present, the
	// leaf also chains to it, so the finding goes away.
	renewed := pkitest.Root(t, "short-ca", pkitest.Opts{Key: ca.Key, NotAfter: now.Add(1000 * day)})
	fs = run(t, &inventory.Snapshot{Observations: []inventory.Observation{secret("s", ca.Cert, renewed.Cert, leaf.Cert)}})
	hasNot(t, fs, "OUTLIVES_ISSUER")
}

func TestWeakCrypto(t *testing.T) {
	ca := pkitest.Root(t, "ca", pkitest.Opts{RSABits: 2048})
	weak := ca.Issue(t, "rsa1024", pkitest.Opts{RSABits: 1024})
	sha1 := ca.Issue(t, "sha1-leaf", pkitest.Opts{SigAlg: x509.SHA1WithRSA})
	sha1Root := pkitest.Root(t, "sha1-root", pkitest.Opts{RSABits: 2048, SigAlg: x509.SHA1WithRSA})

	fs := run(t, &inventory.Snapshot{Observations: []inventory.Observation{secret("s", ca.Cert, weak.Cert, sha1.Cert, sha1Root.Cert)}})
	has(t, fs, "WEAK_KEY:rsa1024")
	hasNot(t, fs, "WEAK_KEY:ca")
	has(t, fs, "WEAK_SIGNATURE:sha1-leaf")
	// A root's self-signature is never verified, so SHA-1 there is not a finding.
	for _, c := range codes(fs) {
		if c == "WEAK_SIGNATURE:sha1-root" {
			t.Error("SHA-1 on a self-signed root must not be flagged")
		}
	}
}

func TestCAKeyExposed(t *testing.T) {
	ca := pkitest.Root(t, "issuer-ca", pkitest.Opts{})
	o := secret("ca-keypair", ca.Cert)
	o.Location.HasPrivateKey = true
	o2 := o // the same CA again under ca.crt, as cert-manager stores it
	o2.Location.Key = "ca.crt"

	fs := run(t, &inventory.Snapshot{Observations: []inventory.Observation{o, o2}})
	if f := has(t, fs, "CA_KEY_EXPOSED:issuer-ca"); f.Severity != analyze.Medium {
		t.Errorf("CA key in a Secret: want medium, got %s", f.Severity)
	}
	n := 0
	for _, c := range codes(fs) {
		if c == "CA_KEY_EXPOSED:issuer-ca" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("want one finding per Secret, got %d", n)
	}
}

// The classic outage: the webhook's serving cert was re-issued by a new CA,
// but the caBundle still holds the old CA. The apiserver rejects every call.
func TestTrustMismatch(t *testing.T) {
	oldCA := pkitest.Root(t, "webhook-ca", pkitest.Opts{})
	newCA := pkitest.Root(t, "webhook-ca", pkitest.Opts{})
	const host = "policy.system.svc"

	webhook := &inventory.Consumer{Kind: "ValidatingWebhookConfiguration", Name: "policy", Detail: "validate.policy.io"}
	bundle := inventory.Observation{Certs: []*x509.Certificate{oldCA.Cert}, Location: inventory.Location{Kind: webhook.Kind, Name: webhook.Name}, Consumer: webhook}
	snapshot := func(serving *pkitest.Issued) *inventory.Snapshot {
		return &inventory.Snapshot{
			Observations: []inventory.Observation{bundle},
			Bindings: []inventory.Binding{{Consumer: webhook, ServerName: host, Candidates: []inventory.ServedChain{
				{Location: inventory.Location{Kind: "Secret", Namespace: "system", Name: "policy-tls", Key: "tls.crt"}, Chain: []*x509.Certificate{serving.Cert}},
			}}},
		}
	}

	t.Run("bundle matches", func(t *testing.T) {
		fs := run(t, snapshot(oldCA.Issue(t, host, pkitest.Opts{DNSNames: []string{host}})))
		hasNot(t, fs, "TRUST_MISMATCH")
	})
	t.Run("rotated CA, stale bundle", func(t *testing.T) {
		fs := run(t, snapshot(newCA.Issue(t, host, pkitest.Opts{DNSNames: []string{host}})))
		f := has(t, fs, "TRUST_MISMATCH:"+host)
		if f.Severity != analyze.Critical || !strings.Contains(f.Message, "unknown authority") {
			t.Errorf("got %s %q", f.Severity, f.Message)
		}
	})
	t.Run("right CA, wrong name", func(t *testing.T) {
		fs := run(t, snapshot(oldCA.Issue(t, "other", pkitest.Opts{DNSNames: []string{"other.system.svc"}})))
		f := has(t, fs, "TRUST_MISMATCH:other")
		if !strings.Contains(f.Message, "policy.system.svc") {
			t.Errorf("message should name the dialed host: %q", f.Message)
		}
	})
	t.Run("serving cert not found", func(t *testing.T) {
		s := snapshot(oldCA.Issue(t, host, pkitest.Opts{DNSNames: []string{host}}))
		s.Bindings[0].Candidates = nil
		s.Bindings[0].Note = "pods mount no secrets"
		fs := run(t, s)
		has(t, fs, "SERVING_CERT_UNKNOWN:policy")
	})
}

func TestLeafPinnedInBundle(t *testing.T) {
	ca := pkitest.Root(t, "ca", pkitest.Opts{})
	leaf := ca.Issue(t, "pinned", pkitest.Opts{})
	c := &inventory.Consumer{Kind: "APIService", Name: "v1.metrics"}

	fs := run(t, &inventory.Snapshot{Observations: []inventory.Observation{
		{Certs: []*x509.Certificate{leaf.Cert}, Location: inventory.Location{Kind: c.Kind, Name: c.Name}, Consumer: c},
	}})
	has(t, fs, "LEAF_IN_TRUST_BUNDLE:pinned")
}

func TestParseSeverity(t *testing.T) {
	if s, err := analyze.ParseSeverity("HIGH"); err != nil || s != analyze.High {
		t.Errorf("got %v %v", s, err)
	}
	if _, err := analyze.ParseSeverity("bogus"); err == nil {
		t.Error("want error")
	}
}
