package source_test

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/DenisTime/certgraph/internal/inventory"
	"github.com/DenisTime/certgraph/internal/pkitest"
	"github.com/DenisTime/certgraph/internal/source"
)

func dynClient(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		{Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices"}:             "APIServiceList",
		{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}: "CustomResourceDefinitionList",
	}, objs...)
}

func findLocation(g *inventory.Graph, name string) []inventory.Location {
	for _, c := range g.Certs() {
		if c.Name() == name {
			return c.Locations
		}
	}
	return nil
}

func TestKubeDiscover(t *testing.T) {
	ca := pkitest.Root(t, "webhook-ca", pkitest.Opts{})
	inter := ca.Issue(t, "webhook-inter", pkitest.Opts{IsCA: true})
	serving := inter.Issue(t, "policy.system.svc", pkitest.Opts{DNSNames: []string{"policy.system.svc"}})
	metricsCA := pkitest.Root(t, "metrics-ca", pkitest.Opts{})

	labels := map[string]string{"app": "policy"}
	objs := []runtime.Object{
		// The webhook's serving secret: leaf + intermediate, and the leaf's key.
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "system", Name: "policy-tls"},
			Type:       corev1.SecretTypeTLS,
			Data: map[string][]byte{
				"tls.crt": pkitest.PEM(serving.Cert, inter.Cert),
				"tls.key": pkitest.KeyPEM(t, serving.Key),
			},
		},
		// A CA keypair kept in the cluster (like a cert-manager CA Issuer).
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "system", Name: "ca-keypair"},
			Data: map[string][]byte{
				"tls.crt": pkitest.PEM(ca.Cert),
				"tls.key": pkitest.KeyPEM(t, ca.Key),
			},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "trust"},
			Data:       map[string]string{"ca.crt": string(pkitest.PEM(ca.Cert)), "note": "not a cert"},
		},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "system", Name: "policy"},
			Spec:       corev1.ServiceSpec{Selector: labels},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "system", Name: "policy-0", Labels: labels},
			Spec: corev1.PodSpec{Volumes: []corev1.Volume{{
				Name:         "certs",
				VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "policy-tls"}},
			}}},
		},
		&admissionv1.ValidatingWebhookConfiguration{
			ObjectMeta: metav1.ObjectMeta{Name: "policy"},
			Webhooks: []admissionv1.ValidatingWebhook{{
				Name: "validate.policy.io",
				ClientConfig: admissionv1.WebhookClientConfig{
					Service:  &admissionv1.ServiceReference{Namespace: "system", Name: "policy"},
					CABundle: pkitest.PEM(ca.Cert),
				},
			}},
		},
	}
	apiService := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
		"metadata": map[string]any{"name": "v1beta1.metrics.k8s.io"},
		"spec": map[string]any{
			"service":  map[string]any{"namespace": "kube-system", "name": "metrics-server"},
			"caBundle": base64.StdEncoding.EncodeToString(pkitest.PEM(metricsCA.Cert)),
		},
	}}
	localAPIService := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
		"metadata": map[string]any{"name": "v1."},
		"spec":     map[string]any{},
	}}

	k := &source.Kube{Client: fake.NewClientset(objs...), Dynamic: dynClient(apiService, localAPIService)}
	snap := k.Discover(context.Background())
	if len(snap.Warnings) > 0 {
		t.Fatalf("unexpected warnings: %v", snap.Warnings)
	}
	g := inventory.Build(snap)

	// The CA shows up in 3 places: the keypair secret, the ConfigMap and the caBundle.
	locs := findLocation(g, "webhook-ca")
	if len(locs) != 3 {
		t.Fatalf("webhook-ca locations = %v, want 3", locs)
	}
	var keyFlags int
	for _, l := range locs {
		if l.HasPrivateKey {
			keyFlags++
			if l.Name != "ca-keypair" {
				t.Errorf("private key attributed to the wrong place: %s", l)
			}
		}
	}
	if keyFlags != 1 {
		t.Errorf("want the CA key found exactly once, got %d", keyFlags)
	}
	// The intermediate shares a tls.crt with a leaf whose key is present: it
	// must NOT be marked as having its private key there.
	for _, l := range findLocation(g, "webhook-inter") {
		if l.HasPrivateKey {
			t.Errorf("intermediate wrongly marked with a private key at %s", l)
		}
	}

	// Bindings: the webhook traced to the pod's mounted secret; the remote
	// APIService has a bundle; the local one ("v1.") is skipped.
	if len(snap.Bindings) != 2 {
		t.Fatalf("bindings = %d, want 2 (webhook + metrics APIService)", len(snap.Bindings))
	}
	wb := snap.Bindings[0]
	if wb.ServerName != "policy.system.svc" || len(wb.Candidates) != 1 || len(wb.Candidates[0].Chain) != 2 {
		t.Fatalf("webhook binding = %+v", wb)
	}
	mb := snap.Bindings[1]
	if mb.Consumer.Kind != "APIService" || len(mb.Candidates) != 0 || mb.Note == "" {
		t.Errorf("metrics binding should have no candidates (no such service) and a note: %+v", mb)
	}
	if got := len(g.TrustedCerts(mb.Consumer)); got != 1 {
		t.Errorf("metrics APIService trusts %d certs, want 1", got)
	}
}

func TestKubeWebhookWithoutBundleUsesSystemRoots(t *testing.T) {
	url := "https://hooks.example.com/validate"
	cs := fake.NewClientset(&admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "external"},
		Webhooks:   []admissionv1.MutatingWebhook{{Name: "m.example.com", ClientConfig: admissionv1.WebhookClientConfig{URL: &url}}},
	})
	snap := (&source.Kube{Client: cs}).Discover(context.Background())
	if len(snap.Bindings) != 1 {
		t.Fatalf("bindings = %d", len(snap.Bindings))
	}
	b := snap.Bindings[0]
	if !b.Consumer.UsesSystemRoots || b.ServerName != "hooks.example.com" {
		t.Errorf("binding = %+v consumer = %+v", b, b.Consumer)
	}
}

func TestFilesKubeadmLayout(t *testing.T) {
	dir := t.TempDir()
	ca := pkitest.Root(t, "kubernetes", pkitest.Opts{})
	apiserver := ca.Issue(t, "kube-apiserver", pkitest.Opts{})
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("ca.crt", pkitest.PEM(ca.Cert))
	write("ca.key", pkitest.KeyPEM(t, ca.Key))
	write("apiserver.crt", pkitest.PEM(apiserver.Cert))
	write("apiserver.key", pkitest.KeyPEM(t, ca.Key)) // wrong key on purpose: must not count
	write("sa.pub", []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"))

	snap, err := source.Files([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	g := inventory.Build(snap)
	if n := len(g.Certs()); n != 2 {
		t.Fatalf("want 2 certs, got %d", n)
	}
	if l := findLocation(g, "kubernetes"); len(l) != 1 || !l[0].HasPrivateKey {
		t.Errorf("ca.crt should be paired with ca.key: %v", l)
	}
	if l := findLocation(g, "kube-apiserver"); len(l) != 1 || l[0].HasPrivateKey {
		t.Errorf("apiserver.key does not match apiserver.crt and must not pair: %v", l)
	}
}
