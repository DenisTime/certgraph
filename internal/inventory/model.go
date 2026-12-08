// Package inventory holds certgraph's data model: where certificates were
// found, who trusts which CAs, and the graph that links them.
package inventory

import (
	"crypto/x509"
	"fmt"
)

// Location says where a certificate was found.
type Location struct {
	Kind      string // Secret, ConfigMap, Endpoint, File, Kubeconfig, or a consumer kind for CA bundles
	Namespace string // empty for cluster-scoped objects, files and endpoints
	Name      string
	Key       string // data key, field path or file name inside the object

	// HasPrivateKey is true when the same object also holds the private key
	// that matches this certificate (checked, not guessed from key names).
	HasPrivateKey bool
}

func (l Location) String() string {
	s := l.Kind + " "
	if l.Namespace != "" {
		s += l.Namespace + "/"
	}
	s += l.Name
	if l.Key != "" {
		s += " [" + l.Key + "]"
	}
	return s
}

// Consumer is something that trusts CA certificates to authenticate a server:
// a webhook's caBundle, an APIService, a CRD conversion webhook, a kubeconfig.
type Consumer struct {
	Kind      string
	Namespace string
	Name      string
	Detail    string // e.g. the webhook name inside a WebhookConfiguration

	// UsesSystemRoots is true when the consumer has no CA bundle of its own and
	// falls back to the system trust store; certgraph cannot see that store.
	UsesSystemRoots bool
	// SkipsVerification is true when the consumer is configured to skip TLS
	// verification altogether (APIService insecureSkipTLSVerify).
	SkipsVerification bool
}

// Key identifies a consumer uniquely inside one snapshot.
func (c *Consumer) Key() string {
	return fmt.Sprintf("%s/%s/%s#%s", c.Kind, c.Namespace, c.Name, c.Detail)
}

func (c *Consumer) String() string {
	s := c.Kind + " "
	if c.Namespace != "" {
		s += c.Namespace + "/"
	}
	s += c.Name
	if c.Detail != "" {
		s += " (" + c.Detail + ")"
	}
	return s
}

// Observation is one raw result from a source. If Consumer is set, the
// certificates are a CA bundle that the consumer trusts.
type Observation struct {
	Certs    []*x509.Certificate
	Location Location
	Consumer *Consumer
}

// ServedChain is a certificate chain a server presents, or is expected to
// present: leaf first, then any intermediates.
type ServedChain struct {
	Location Location
	Chain    []*x509.Certificate
}

// Binding connects a consumer to the server it will talk to, so the analysis
// can check that the consumer's CA bundle actually verifies what it will be served.
type Binding struct {
	Consumer   *Consumer
	ServerName string // the DNS name or IP the consumer dials, e.g. svc.ns.svc
	Candidates []ServedChain
	// Why candidates may be missing, for the report (e.g. "webhook uses a URL").
	Note string
}

// Snapshot is everything the sources found in one scan.
type Snapshot struct {
	Observations []Observation
	Bindings     []Binding
	Warnings     []string // partial failures, e.g. RBAC denied listing Secrets
}
