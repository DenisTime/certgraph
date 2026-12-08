// Package analyze turns a certificate graph into findings.
package analyze

import (
	"crypto/dsa" //nolint:staticcheck // detected only to flag it as weak
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/DenisTime/certgraph/internal/inventory"
)

// Severity orders findings. Higher is worse.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string { return severityNames[s] }

// ParseSeverity accepts the lower-case names used in reports.
func ParseSeverity(s string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(s, n) {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want one of %s)", s, strings.Join(severityNames, ", "))
}

// Finding codes.
const (
	CodeExpired              = "EXPIRED"
	CodeNotYetValid          = "NOT_YET_VALID"
	CodeExpiringSoon         = "EXPIRING_SOON"
	CodeOutlivesIssuer       = "OUTLIVES_ISSUER"
	CodeWeakKey              = "WEAK_KEY"
	CodeWeakSignature        = "WEAK_SIGNATURE"
	CodeCAKeyExposed         = "CA_KEY_EXPOSED"
	CodeLeafPinned           = "LEAF_IN_TRUST_BUNDLE"
	CodeTrustMismatch        = "TRUST_MISMATCH"
	CodeServingCertUnknown   = "SERVING_CERT_UNKNOWN"
	CodeVerificationOff      = "TLS_VERIFICATION_DISABLED"
	CodeSystemRootsUnchecked = "SYSTEM_ROOTS_UNCHECKED"
)

// Finding is one problem or notable fact.
type Finding struct {
	Severity Severity
	Code     string
	Cert     *inventory.Cert     // nil for consumer-level findings
	Consumer *inventory.Consumer // nil for certificate-level findings
	Message  string
}

// Options controls the analysis.
type Options struct {
	Now        time.Time
	WarnWithin time.Duration // EXPIRING_SOON threshold
}

// Run checks every certificate and every consumer binding.
func Run(g *inventory.Graph, bindings []inventory.Binding, o Options) []Finding {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	var out []Finding
	for _, c := range g.Certs() {
		out = append(out, checkValidity(c, o)...)
		out = append(out, checkOutlivesIssuer(g, c, o)...)
		out = append(out, checkCrypto(c)...)
		out = append(out, checkCAKey(c)...)
	}
	for _, consumer := range g.Consumers() {
		for _, c := range g.TrustedCerts(consumer) {
			if !c.IsCA() {
				out = append(out, Finding{Low, CodeLeafPinned, c, consumer,
					fmt.Sprintf("%s trusts the leaf certificate %q directly instead of a CA; the leaf and the bundle must be rotated in lockstep", consumer, c.Name())})
			}
		}
	}
	for _, b := range bindings {
		out = append(out, checkBinding(g, b, o)...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].Code < out[j].Code
	})
	return out
}

// expiryThreshold is the smaller of the warning window and a third of the
// certificate's lifetime. Renewal tools (cert-manager's default, kubelet
// rotation) renew at about two thirds of the lifetime, so a short-lived
// certificate with hours left is healthy, while one in its last third means
// renewal is failing. A fixed window alone would flag every 1-hour cert.
func expiryThreshold(x *x509.Certificate, window time.Duration) time.Duration {
	if third := x.NotAfter.Sub(x.NotBefore) / 3; third < window {
		return third
	}
	return window
}

func humanDuration(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d days", days(d))
	case d >= 2*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	}
	return fmt.Sprintf("%d minutes", int(d.Minutes()))
}

func days(d time.Duration) int { return int(math.Floor(d.Hours() / 24)) }

func inUse(c *inventory.Cert) bool {
	if len(c.TrustedBy) > 0 {
		return true
	}
	for _, l := range c.Locations {
		if l.Kind == "Endpoint" {
			return true
		}
	}
	return false
}

func checkValidity(c *inventory.Cert, o Options) []Finding {
	x := c.X509
	switch {
	case o.Now.After(x.NotAfter):
		sev := High
		why := ""
		if inUse(c) {
			sev, why = Critical, " and is still served or trusted"
		}
		return []Finding{{sev, CodeExpired, c, nil,
			fmt.Sprintf("%q expired %d days ago (%s)%s", c.Name(), days(o.Now.Sub(x.NotAfter)), x.NotAfter.Format(time.DateOnly), why)}}
	case o.Now.Before(x.NotBefore):
		return []Finding{{Medium, CodeNotYetValid, c, nil,
			fmt.Sprintf("%q is not valid until %s (clock skew or pre-issued)", c.Name(), x.NotBefore.Format(time.RFC3339))}}
	case x.NotAfter.Sub(o.Now) <= expiryThreshold(x, o.WarnWithin):
		left := x.NotAfter.Sub(o.Now)
		sev := Medium
		if left <= 7*24*time.Hour {
			sev = High
		}
		msg := fmt.Sprintf("%q expires in %s (%s)", c.Name(), humanDuration(left), x.NotAfter.Format(time.RFC3339))
		if lifetime := x.NotAfter.Sub(x.NotBefore); lifetime/3 < o.WarnWithin {
			msg += fmt.Sprintf("; it is in the last third of its %s lifetime, when automated renewal should already have replaced it", humanDuration(lifetime))
		}
		return []Finding{{sev, CodeExpiringSoon, c, nil, msg}}
	}
	return nil
}

// A certificate cannot be valid past its issuer: once the issuer expires,
// path validation fails even though the child is still "in date". Only
// report it when every known issuer expires first (a renewed CA may cover it).
func checkOutlivesIssuer(g *inventory.Graph, c *inventory.Cert, o Options) []Finding {
	links := g.Issuers(c)
	if len(links) == 0 || o.Now.After(c.X509.NotAfter) {
		return nil
	}
	var latest *inventory.Cert
	for _, l := range links {
		if latest == nil || l.Issuer.X509.NotAfter.After(latest.X509.NotAfter) {
			latest = l.Issuer
		}
	}
	if !c.X509.NotAfter.After(latest.X509.NotAfter) {
		return nil
	}
	return []Finding{{Medium, CodeOutlivesIssuer, c, nil,
		fmt.Sprintf("%q is valid until %s but its issuer %q expires %s; the chain breaks %d days early",
			c.Name(), c.X509.NotAfter.Format(time.DateOnly), latest.Name(), latest.X509.NotAfter.Format(time.DateOnly),
			days(c.X509.NotAfter.Sub(latest.X509.NotAfter)))}}
}

func checkCrypto(c *inventory.Cert) []Finding {
	var out []Finding
	switch k := c.X509.PublicKey.(type) {
	case *rsa.PublicKey:
		if bits := k.N.BitLen(); bits < 2048 {
			out = append(out, Finding{High, CodeWeakKey, c, nil, fmt.Sprintf("%q uses a %d-bit RSA key (minimum 2048)", c.Name(), bits)})
		}
	case *ecdsa.PublicKey:
		if bits := k.Curve.Params().BitSize; bits < 256 {
			out = append(out, Finding{High, CodeWeakKey, c, nil, fmt.Sprintf("%q uses a %d-bit elliptic curve (minimum 256)", c.Name(), bits)})
		}
	case *dsa.PublicKey:
		out = append(out, Finding{High, CodeWeakKey, c, nil, fmt.Sprintf("%q uses DSA, which is deprecated", c.Name())})
	}
	// A root's self-signature is never checked during path validation (the
	// root is trusted as-is), so SHA-1 on a self-signed root is not a weakness.
	if !c.SelfSigned() {
		switch c.X509.SignatureAlgorithm {
		case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
			out = append(out, Finding{High, CodeWeakSignature, c, nil,
				fmt.Sprintf("%q is signed with %s; modern clients (including Go) reject it", c.Name(), c.X509.SignatureAlgorithm)})
		}
	}
	return out
}

func checkCAKey(c *inventory.Cert) []Finding {
	if !c.IsCA() {
		return nil
	}
	trust := ""
	if n := len(c.TrustedBy); n > 0 {
		trust = fmt.Sprintf("; %d consumer(s) trust this CA", n)
	}
	var out []Finding
	seen := map[string]bool{}
	for _, l := range c.Locations {
		if !l.HasPrivateKey {
			continue
		}
		// One finding per object: cert-manager stores a CA in both ca.crt
		// and tls.crt of the same Secret, next to one tls.key.
		obj := l
		obj.Key = ""
		if seen[obj.String()] {
			continue
		}
		seen[obj.String()] = true
		if l.Kind == "File" {
			out = append(out, Finding{Info, CodeCAKeyExposed, c, nil,
				fmt.Sprintf("the private key of CA %q is on disk next to %s: anyone who can read it can issue certificates under this CA%s", c.Name(), l.Name, trust)})
			continue
		}
		out = append(out, Finding{Medium, CodeCAKeyExposed, c, nil,
			fmt.Sprintf("the private key of CA %q is stored in %s: anyone who can read that object can issue certificates under this CA%s", c.Name(), obj, trust)})
	}
	return out
}

// checkBinding answers: will this consumer accept the certificate it is
// going to be served? It runs the same path validation a Go client (like the
// kube-apiserver calling a webhook) would: the consumer's bundle as roots,
// only the intermediates the server sends, and the name the consumer dials.
func checkBinding(g *inventory.Graph, b inventory.Binding, o Options) []Finding {
	c := b.Consumer
	if c.SkipsVerification {
		return []Finding{{Medium, CodeVerificationOff, nil, c,
			fmt.Sprintf("%s skips TLS verification: anything on the network path can impersonate the server", c)}}
	}
	if c.UsesSystemRoots {
		return []Finding{{Info, CodeSystemRootsUnchecked, nil, c,
			fmt.Sprintf("%s has no CA bundle and relies on the client's system roots, which certgraph cannot see", c)}}
	}

	var candidates []inventory.ServedChain
	for _, sc := range b.Candidates {
		if len(sc.Chain) > 0 && !inventory.IsCACert(sc.Chain[0]) {
			candidates = append(candidates, sc)
		}
	}
	if len(candidates) == 0 {
		note := b.Note
		if note == "" {
			note = "no serving certificate found"
		}
		return []Finding{{Info, CodeServingCertUnknown, nil, c,
			fmt.Sprintf("%s: cannot check trust for %s: %s", c, b.ServerName, note)}}
	}

	roots := x509.NewCertPool()
	for _, t := range g.TrustedCerts(c) {
		roots.AddCert(t.X509)
	}
	var fails []string
	for _, sc := range candidates {
		inter := x509.NewCertPool()
		for _, x := range sc.Chain[1:] {
			inter.AddCert(x)
		}
		_, err := sc.Chain[0].Verify(x509.VerifyOptions{
			DNSName:       b.ServerName,
			Roots:         roots,
			Intermediates: inter,
			CurrentTime:   o.Now,
		})
		if err == nil {
			return nil
		}
		fails = append(fails, fmt.Sprintf("%s: %v", sc.Location, err))
	}
	return []Finding{{Critical, CodeTrustMismatch, g.Cert(inventory.Fingerprint(candidates[0].Chain[0])), c,
		fmt.Sprintf("%s will reject the server at %s: %s", c, b.ServerName, strings.Join(fails, "; "))}}
}
