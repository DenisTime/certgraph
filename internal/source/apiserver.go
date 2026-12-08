package source

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"os"
	"time"

	"k8s.io/client-go/rest"

	"github.com/DenisTime/certgraph/internal/inventory"
)

// APIServer records three things from a kubeconfig context:
//   - the chain the kube-apiserver actually serves (read with a TLS handshake),
//   - the CA bundle the kubeconfig trusts, bound to that endpoint so the
//     analysis can check that the kubeconfig would accept it,
//   - the client certificate the kubeconfig authenticates with, if any
//     (kubeadm's admin.conf certificate expires after a year).
func APIServer(ctx context.Context, cfg *rest.Config, contextName string) *inventory.Snapshot {
	s := &inventory.Snapshot{}
	u, err := url.Parse(cfg.Host)
	if err != nil || u.Host == "" {
		s.Warnings = append(s.Warnings, fmt.Sprintf("api server: cannot parse host %q", cfg.Host))
		return s
	}
	hostport := u.Host
	if u.Port() == "" {
		hostport = net.JoinHostPort(u.Hostname(), "443")
	}
	serverName := cfg.ServerName
	if serverName == "" {
		serverName = u.Hostname()
	}

	consumer := &inventory.Consumer{Kind: "Kubeconfig", Name: contextName, Detail: "certificate-authority", SkipsVerification: cfg.Insecure}
	caData := cfg.CAData
	if len(caData) == 0 && cfg.CAFile != "" {
		caData, err = os.ReadFile(cfg.CAFile)
		if err != nil {
			s.Warnings = append(s.Warnings, fmt.Sprintf("kubeconfig CA file: %v", err))
		}
	}
	if certs := parseCerts(caData); len(certs) > 0 {
		s.Observations = append(s.Observations, inventory.Observation{
			Certs:    certs,
			Location: inventory.Location{Kind: "Kubeconfig", Name: contextName, Key: "certificate-authority"},
			Consumer: consumer,
		})
	} else if !consumer.SkipsVerification {
		consumer.UsesSystemRoots = true
	}

	certData := cfg.CertData
	if len(certData) == 0 && cfg.CertFile != "" {
		certData, _ = os.ReadFile(cfg.CertFile)
	}
	keyData := cfg.KeyData
	if len(keyData) == 0 && cfg.KeyFile != "" {
		keyData, _ = os.ReadFile(cfg.KeyFile)
	}
	if certs := parseCerts(certData); len(certs) > 0 {
		loc := inventory.Location{Kind: "Kubeconfig", Name: contextName, Key: "client-certificate"}
		s.Observations = append(s.Observations, observe(certs, loc, parsePrivateKeys(keyData), nil)...)
	}

	b := inventory.Binding{Consumer: consumer, ServerName: serverName}
	chain, err := servedChain(ctx, hostport, serverName)
	if err != nil {
		b.Note = err.Error()
		s.Warnings = append(s.Warnings, fmt.Sprintf("api server %s: %v", hostport, err))
	} else {
		b.Candidates = []inventory.ServedChain{{
			Location: inventory.Location{Kind: "Endpoint", Name: hostport},
			Chain:    chain.PeerCertificates,
		}}
	}
	s.Bindings = append(s.Bindings, b)
	return s
}

// servedChain completes a TLS handshake and returns what the server presented.
// Verification is off on purpose and is safe here: the connection is closed
// right after the handshake, no client certificate, token or request is ever
// sent over it, and its only purpose is to see the chain even when it is
// broken. The analysis then verifies that chain properly against the
// kubeconfig's CA bundle (see analyze.checkBinding).
func servedChain(ctx context.Context, hostport, serverName string) (tls.ConnectionState, error) {
	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config:    &tls.Config{ServerName: serverName, InsecureSkipVerify: true}, //nolint:gosec // inspection only, see above
	}
	conn, err := d.DialContext(ctx, "tcp", hostport)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer func() { _ = conn.Close() }()
	return conn.(*tls.Conn).ConnectionState(), nil
}
