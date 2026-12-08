package render

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"io"
	"strconv"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

// Version is set by the CLI at build time.
var Version = "dev"

// Signature algorithm OIDs (RFC 4055, RFC 5758, RFC 8410).
var sigAlgOID = map[x509.SignatureAlgorithm]string{
	x509.MD5WithRSA:       "1.2.840.113549.1.1.4",
	x509.SHA1WithRSA:      "1.2.840.113549.1.1.5",
	x509.SHA256WithRSA:    "1.2.840.113549.1.1.11",
	x509.SHA384WithRSA:    "1.2.840.113549.1.1.12",
	x509.SHA512WithRSA:    "1.2.840.113549.1.1.13",
	x509.SHA256WithRSAPSS: "1.2.840.113549.1.1.10",
	x509.SHA384WithRSAPSS: "1.2.840.113549.1.1.10",
	x509.SHA512WithRSAPSS: "1.2.840.113549.1.1.10",
	x509.ECDSAWithSHA1:    "1.2.840.10045.4.1",
	x509.ECDSAWithSHA256:  "1.2.840.10045.4.3.2",
	x509.ECDSAWithSHA384:  "1.2.840.10045.4.3.3",
	x509.ECDSAWithSHA512:  "1.2.840.10045.4.3.4",
	x509.PureEd25519:      "1.3.101.112",
}

// Public key algorithm OIDs (RFC 3279, RFC 5480, RFC 8410).
var keyFamilyOID = map[string]string{
	"RSA":     "1.2.840.113549.1.1.1",
	"ECDSA":   "1.2.840.10045.2.1",
	"Ed25519": "1.3.101.112",
}

// CBOM writes a CycloneDX 1.6 cryptographic bill of materials: one component
// per certificate, per public key and per algorithm, linked by bom-ref. Every
// classical public-key algorithm gets nistQuantumSecurityLevel 0, which is
// what post-quantum migration planning filters on.
func CBOM(w io.Writer, r Report) error {
	g := r.Graph
	var comps []cdx.Component
	seen := map[string]bool{}
	add := func(c cdx.Component) {
		if !seen[c.BOMRef] {
			seen[c.BOMRef] = true
			comps = append(comps, c)
		}
	}
	zero := 0

	for _, c := range g.Certs() {
		x := c.X509
		k := describeKey(c)

		keyAlgRef := "crypto/algorithm/" + k.Name
		levels := cdx.CryptoAlgorithmProperties{
			Primitive:                cdx.CryptoPrimitiveSignature,
			ParameterSetIdentifier:   paramSet(k),
			Curve:                    k.Curve,
			ExecutionEnvironment:     cdx.CryptoExecutionEnvironmentUnknown,
			ImplementationPlatform:   cdx.ImplementationPlatformUnknown,
			CryptoFunctions:          &[]cdx.CryptoFunction{cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify},
			NistQuantumSecurityLevel: &zero,
		}
		if k.Classical > 0 {
			lvl := k.Classical
			levels.ClassicalSecurityLevel = &lvl
		}
		add(cdx.Component{
			Type: cdx.ComponentTypeCryptographicAsset, BOMRef: keyAlgRef, Name: k.Name,
			CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeAlgorithm, AlgorithmProperties: &levels, OID: keyFamilyOID[k.Family]},
		})

		sigRef := "crypto/algorithm/" + x.SignatureAlgorithm.String()
		add(cdx.Component{
			Type: cdx.ComponentTypeCryptographicAsset, BOMRef: sigRef, Name: x.SignatureAlgorithm.String(),
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					Primitive:                cdx.CryptoPrimitiveSignature,
					CryptoFunctions:          &[]cdx.CryptoFunction{cdx.CryptoFunctionVerify},
					NistQuantumSecurityLevel: &zero,
				},
				OID: sigAlgOID[x.SignatureAlgorithm],
			},
		})

		spki := sha256.Sum256(x.RawSubjectPublicKeyInfo)
		keyRef := "crypto/key/" + hex.EncodeToString(spki[:])
		bits := k.Bits
		add(cdx.Component{
			Type: cdx.ComponentTypeCryptographicAsset, BOMRef: keyRef, Name: k.Name + " public key",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
				RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
					Type: cdx.RelatedCryptoMaterialTypePublicKey, AlgorithmRef: cdx.BOMReference(keyAlgRef), Size: &bits, Format: "SubjectPublicKeyInfo",
				},
			},
		})

		var props []cdx.Property
		props = append(props, cdx.Property{Name: "certgraph:kind", Value: certKind(g, c)})
		for _, l := range c.Locations {
			props = append(props, cdx.Property{Name: "certgraph:location", Value: l.String()})
		}
		for _, l := range g.Issuers(c) {
			props = append(props, cdx.Property{Name: "certgraph:issuedBy", Value: "crypto/certificate/" + l.Issuer.ID})
		}
		for _, t := range c.TrustedBy {
			props = append(props, cdx.Property{Name: "certgraph:trustedBy", Value: t.String()})
		}
		add(cdx.Component{
			Type: cdx.ComponentTypeCryptographicAsset, BOMRef: "crypto/certificate/" + c.ID, Name: c.Name(),
			Version:    x.SerialNumber.Text(16),
			Properties: &props,
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeCertificate,
				CertificateProperties: &cdx.CertificateProperties{
					SubjectName:           x.Subject.String(),
					IssuerName:            x.Issuer.String(),
					NotValidBefore:        x.NotBefore.UTC().Format(time.RFC3339),
					NotValidAfter:         x.NotAfter.UTC().Format(time.RFC3339),
					SignatureAlgorithmRef: cdx.BOMReference(sigRef),
					SubjectPublicKeyRef:   cdx.BOMReference(keyRef),
					CertificateFormat:     "X.509",
					CertificateExtension:  "crt",
				},
			},
		})
	}

	bom := cdx.NewBOM()
	bom.Metadata = &cdx.Metadata{
		Timestamp: r.Now.UTC().Format(time.RFC3339),
		Tools: &cdx.ToolsChoice{Components: &[]cdx.Component{{
			Type: cdx.ComponentTypeApplication, Name: "certgraph", Version: Version,
		}}},
	}
	bom.Components = &comps
	enc := cdx.NewBOMEncoder(w, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	return enc.EncodeVersion(bom, cdx.SpecVersion1_6)
}

func paramSet(k keyAlg) string {
	if k.Family == "RSA" && k.Bits > 0 {
		return strconv.Itoa(k.Bits)
	}
	return ""
}
