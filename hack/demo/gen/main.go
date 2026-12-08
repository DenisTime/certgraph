// Command gen writes the hand-made certificates the demo cluster needs: the
// mistakes cert-manager would refuse to make for you.
//
//	policy-*        a webhook whose serving cert was re-issued by a new CA
//	                while its caBundle still holds the old CA
//	legacy-*        an RSA-1024 leaf, SHA-1 signed, that outlives its CA
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

const day = 24 * time.Hour

type pair struct {
	cert *x509.Certificate
	key  crypto.Signer
}

var serial int64 = 1000

func issue(cn string, parent *pair, key crypto.Signer, isCA bool, lifetime time.Duration, sigAlg x509.SignatureAlgorithm, dns ...string) *pair {
	serial++
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"certgraph demo"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(lifetime),
		DNSNames:              dns,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		SignatureAlgorithm:    sigAlg,
	}
	if isCA {
		tpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	signerCert, signerKey := tpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signerCert, key.Public(), signerKey)
	if err != nil {
		log.Fatalf("%s: %v", cn, err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		log.Fatal(err)
	}
	return &pair{c, key}
}

func ec() crypto.Signer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	return k
}

func rsaKey(bits int) crypto.Signer {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		log.Fatal(err)
	}
	return k
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: gen OUTDIR")
	}
	out := os.Args[1]
	if err := os.MkdirAll(out, 0o700); err != nil {
		log.Fatal(err)
	}
	write := func(name string, blocks ...*pem.Block) {
		var b []byte
		for _, bl := range blocks {
			b = append(b, pem.EncodeToMemory(bl)...)
		}
		if err := os.WriteFile(filepath.Join(out, name), b, 0o600); err != nil {
			log.Fatal(err)
		}
	}
	cert := func(p *pair) *pem.Block { return &pem.Block{Type: "CERTIFICATE", Bytes: p.cert.Raw} }
	key := func(p *pair) *pem.Block {
		der, err := x509.MarshalPKCS8PrivateKey(p.key)
		if err != nil {
			log.Fatal(err)
		}
		return &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	}

	// The webhook: same CA name, two different keys. The bundle has the old one.
	oldCA := issue("policy-webhook-ca", nil, ec(), true, 5*365*day, 0)
	newCA := issue("policy-webhook-ca", nil, ec(), true, 5*365*day, 0)
	serving := issue("policy-webhook.policy.svc", newCA, ec(), false, 90*day, 0, "policy-webhook.policy.svc")
	write("policy-ca-old.crt", cert(oldCA))
	write("policy-webhook.crt", cert(serving))
	write("policy-webhook.key", key(serving))

	// The legacy app: CA expires in 60 days, its leaf in two years.
	legacyCA := issue("legacy-billing-ca", nil, rsaKey(2048), true, 60*day, x509.SHA256WithRSA)
	legacy := issue("billing.legacy.svc", legacyCA, rsaKey(1024), false, 2*365*day, x509.SHA1WithRSA, "billing.legacy.svc")
	write("legacy-app.crt", cert(legacy), cert(legacyCA))
	write("legacy-app.key", key(legacy))
	log.Printf("wrote demo certificates to %s", out)
}
