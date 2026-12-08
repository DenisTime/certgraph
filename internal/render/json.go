package render

import (
	"encoding/json"
	"io"
	"time"

	"github.com/DenisTime/certgraph/internal/inventory"
)

type jsonReport struct {
	ScannedAt string         `json:"scannedAt"`
	Certs     []jsonCert     `json:"certificates"`
	Consumers []jsonConsumer `json:"consumers"`
	Findings  []jsonFinding  `json:"findings"`
	Warnings  []string       `json:"warnings,omitempty"`
}

type jsonCert struct {
	ID        string               `json:"id"`
	Subject   string               `json:"subject"`
	Issuer    string               `json:"issuer"`
	Serial    string               `json:"serial"`
	Kind      string               `json:"kind"`
	Key       string               `json:"key"`
	SigAlg    string               `json:"signatureAlgorithm"`
	NotBefore time.Time            `json:"notBefore"`
	NotAfter  time.Time            `json:"notAfter"`
	DNSNames  []string             `json:"dnsNames,omitempty"`
	IssuedBy  []jsonIssuer         `json:"issuedBy,omitempty"`
	TrustedBy []string             `json:"trustedBy,omitempty"`
	Locations []inventory.Location `json:"locations"`
}

type jsonIssuer struct {
	ID                string `json:"id"`
	InsecureSignature bool   `json:"insecureSignature,omitempty"`
}

type jsonConsumer struct {
	ID                string   `json:"id"`
	Description       string   `json:"description"`
	Trusts            []string `json:"trusts"`
	UsesSystemRoots   bool     `json:"usesSystemRoots,omitempty"`
	SkipsVerification bool     `json:"skipsVerification,omitempty"`
}

type jsonFinding struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	CertID   string `json:"certificateId,omitempty"`
	Consumer string `json:"consumer,omitempty"`
	Message  string `json:"message"`
}

// JSON prints the whole report for scripts and other tools.
func JSON(w io.Writer, r Report) error {
	g := r.Graph
	out := jsonReport{ScannedAt: r.Now.UTC().Format(time.RFC3339), Warnings: r.Warnings,
		Certs: []jsonCert{}, Consumers: []jsonConsumer{}, Findings: []jsonFinding{}}
	for _, c := range g.Certs() {
		jc := jsonCert{
			ID: c.ID, Subject: c.X509.Subject.String(), Issuer: c.X509.Issuer.String(),
			Serial: c.X509.SerialNumber.Text(16), Kind: certKind(g, c), Key: describeKey(c).Name,
			SigAlg: c.X509.SignatureAlgorithm.String(), NotBefore: c.X509.NotBefore, NotAfter: c.X509.NotAfter,
			DNSNames: c.X509.DNSNames, Locations: c.Locations,
		}
		for _, l := range g.Issuers(c) {
			jc.IssuedBy = append(jc.IssuedBy, jsonIssuer{ID: l.Issuer.ID, InsecureSignature: l.InsecureSignature})
		}
		for _, t := range c.TrustedBy {
			jc.TrustedBy = append(jc.TrustedBy, t.Key())
		}
		out.Certs = append(out.Certs, jc)
	}
	for _, c := range g.Consumers() {
		jc := jsonConsumer{ID: c.Key(), Description: c.String(), Trusts: []string{},
			UsesSystemRoots: c.UsesSystemRoots, SkipsVerification: c.SkipsVerification}
		for _, t := range g.TrustedCerts(c) {
			jc.Trusts = append(jc.Trusts, t.ID)
		}
		out.Consumers = append(out.Consumers, jc)
	}
	for _, f := range r.Findings {
		jf := jsonFinding{Severity: f.Severity.String(), Code: f.Code, Message: f.Message}
		if f.Cert != nil {
			jf.CertID = f.Cert.ID
		}
		if f.Consumer != nil {
			jf.Consumer = f.Consumer.Key()
		}
		out.Findings = append(out.Findings, jf)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

type jsonImpact struct {
	Target    string               `json:"target"`
	Reissue   []string             `json:"reissue"`
	Survivors []jsonSurvivor       `json:"survivors"`
	Rebundle  []string             `json:"rebundle"`
	Locations []inventory.Location `json:"targetLocations"`
}

type jsonSurvivor struct {
	ID  string   `json:"id"`
	Via []string `json:"via"`
}

// ImpactJSON prints an impact report by certificate ID.
func ImpactJSON(w io.Writer, imp inventory.Impact) error {
	out := jsonImpact{Target: imp.Target.ID, Reissue: []string{}, Survivors: []jsonSurvivor{}, Rebundle: []string{}, Locations: imp.Target.Locations}
	for _, c := range imp.Reissue {
		out.Reissue = append(out.Reissue, c.ID)
	}
	for _, s := range imp.Survivors {
		js := jsonSurvivor{ID: s.Cert.ID}
		for _, v := range s.Via {
			js.Via = append(js.Via, v.ID)
		}
		out.Survivors = append(out.Survivors, js)
	}
	for _, c := range imp.Rebundle {
		out.Rebundle = append(out.Rebundle, c.Key())
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
