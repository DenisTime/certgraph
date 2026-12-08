// Package source discovers certificates: in a Kubernetes cluster, on a TLS
// endpoint, or in files on disk.
package source

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"

	"github.com/DenisTime/certgraph/internal/inventory"
)

var certMarker = []byte("-----BEGIN CERTIFICATE-----")

// looksLikePEMCert is a cheap filter before parsing.
func looksLikePEMCert(b []byte) bool { return bytes.Contains(b, certMarker) }

// parseCerts returns every certificate in a PEM bundle, skipping blocks that
// are not certificates or do not parse.
func parseCerts(b []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			return out
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

// parsePrivateKeys returns the public halves of every private key in a PEM
// blob (PKCS#8, PKCS#1 RSA or SEC 1 EC). Encrypted keys are skipped.
func parsePrivateKeys(b []byte) []crypto.PublicKey {
	var out []crypto.PublicKey
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			return out
		}
		var key any
		var err error
		switch block.Type {
		case "PRIVATE KEY":
			key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		case "RSA PRIVATE KEY":
			key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		case "EC PRIVATE KEY":
			key, err = x509.ParseECPrivateKey(block.Bytes)
		default:
			continue
		}
		if err != nil {
			continue
		}
		if s, ok := key.(crypto.Signer); ok {
			out = append(out, s.Public())
		}
	}
}

type publicKeyEqualer interface{ Equal(crypto.PublicKey) bool }

func keyMatches(c *x509.Certificate, keys []crypto.PublicKey) bool {
	pub, ok := c.PublicKey.(publicKeyEqualer)
	if !ok {
		return false
	}
	for _, k := range keys {
		if pub.Equal(k) {
			return true
		}
	}
	return false
}

// observe splits certs into observations so that HasPrivateKey is set only on
// the certificates the keys actually belong to. A tls.crt holding
// [leaf, intermediate] next to the leaf's key must not mark the intermediate
// as "CA key exposed".
func observe(certs []*x509.Certificate, loc inventory.Location, keys []crypto.PublicKey, consumer *inventory.Consumer) []inventory.Observation {
	var with, without []*x509.Certificate
	for _, c := range certs {
		if len(keys) > 0 && keyMatches(c, keys) {
			with = append(with, c)
		} else {
			without = append(without, c)
		}
	}
	var out []inventory.Observation
	if len(without) > 0 {
		out = append(out, inventory.Observation{Certs: without, Location: loc, Consumer: consumer})
	}
	if len(with) > 0 {
		l := loc
		l.HasPrivateKey = true
		out = append(out, inventory.Observation{Certs: with, Location: l, Consumer: consumer})
	}
	return out
}
