// Package pkitest builds small certificate hierarchies in memory for tests.
package pkitest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// Now is the fixed "current time" used by tests.
var Now = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// Issued is a certificate plus its private key.
type Issued struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// Opts tweaks a certificate. Zero values mean sensible defaults.
type Opts struct {
	NotBefore, NotAfter time.Time
	DNSNames            []string
	Key                 crypto.Signer // reuse a key (e.g. a CA re-issued with the same key)
	RSABits             int           // use RSA instead of ECDSA P-256
	SigAlg              x509.SignatureAlgorithm
	IsCA                bool
}

var serial int64

func key(t testing.TB, o Opts) crypto.Signer {
	t.Helper()
	if o.Key != nil {
		return o.Key
	}
	if o.RSABits > 0 {
		k, err := rsa.GenerateKey(rand.Reader, o.RSABits)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func skid(pub crypto.PublicKey) []byte {
	der, _ := x509.MarshalPKIXPublicKey(pub)
	sum := sha1.Sum(der) // RFC 5280 method 1 style key identifier; not a security use
	return sum[:]
}

func template(cn string, o Opts) *x509.Certificate {
	serial++
	nb, na := o.NotBefore, o.NotAfter
	if nb.IsZero() {
		nb = Now.Add(-24 * time.Hour)
	}
	if na.IsZero() {
		na = Now.Add(365 * 24 * time.Hour)
	}
	t := &x509.Certificate{
		SerialNumber:       big.NewInt(serial),
		Subject:            pkix.Name{CommonName: cn},
		NotBefore:          nb,
		NotAfter:           na,
		DNSNames:           o.DNSNames,
		SignatureAlgorithm: o.SigAlg,
	}
	if o.IsCA {
		t.IsCA = true
		t.BasicConstraintsValid = true
		t.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		t.BasicConstraintsValid = true
		t.KeyUsage = x509.KeyUsageDigitalSignature
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	return t
}

// Root makes a self-signed CA.
func Root(t testing.TB, cn string, o Opts) *Issued {
	t.Helper()
	o.IsCA = true
	k := key(t, o)
	tpl := template(cn, o)
	tpl.SubjectKeyId = skid(k.Public())
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	return parse(t, der, k)
}

// Issue makes a certificate signed by parent.
func (parent *Issued) Issue(t testing.TB, cn string, o Opts) *Issued {
	t.Helper()
	k := key(t, o)
	tpl := template(cn, o)
	tpl.SubjectKeyId = skid(k.Public())
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent.Cert, k.Public(), parent.Key)
	if err != nil {
		t.Fatal(err)
	}
	return parse(t, der, k)
}

func parse(t testing.TB, der []byte, k crypto.Signer) *Issued {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &Issued{Cert: c, Key: k}
}

// PEM encodes certificates as concatenated PEM blocks.
func PEM(certs ...*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

// KeyPEM encodes a private key as PKCS#8 PEM.
func KeyPEM(t testing.TB, k crypto.Signer) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}
