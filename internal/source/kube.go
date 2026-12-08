package source

import (
	"context"
	"crypto"
	"encoding/base64"
	"fmt"
	"net/url"
	"sort"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/DenisTime/certgraph/internal/inventory"
)

var (
	apiServiceGVR = schema.GroupVersionResource{Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices"}
	crdGVR        = schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}
)

// Kube discovers certificates and trust relationships through the Kubernetes API.
type Kube struct {
	Client    kubernetes.Interface
	Dynamic   dynamic.Interface // for APIServices and CRDs, to avoid heavy typed clients
	Namespace string            // "" scans all namespaces

	snap    *inventory.Snapshot
	secrets map[string]*corev1.Secret // ns/name -> secret, filled while listing
	served  map[string]serviceLookup  // ns/name of a Service -> what its pods serve
}

type serviceLookup struct {
	chains []inventory.ServedChain
	note   string
}

// Discover runs every Kubernetes source. Permission errors on one resource
// become warnings so a partly-privileged user still gets a report.
func (k *Kube) Discover(ctx context.Context) *inventory.Snapshot {
	k.snap = &inventory.Snapshot{}
	k.secrets = map[string]*corev1.Secret{}
	k.served = map[string]serviceLookup{}

	k.listSecrets(ctx)
	k.listConfigMaps(ctx)
	k.webhooks(ctx)
	if k.Dynamic != nil {
		k.apiServices(ctx)
		k.crdConversions(ctx)
	}
	return k.snap
}

func (k *Kube) warn(format string, args ...any) {
	k.snap.Warnings = append(k.snap.Warnings, fmt.Sprintf(format, args...))
}

func (k *Kube) listSecrets(ctx context.Context) {
	opts := metav1.ListOptions{Limit: 500}
	for {
		list, err := k.Client.CoreV1().Secrets(k.Namespace).List(ctx, opts)
		if err != nil {
			k.warn("list secrets: %v", err)
			return
		}
		for i := range list.Items {
			s := &list.Items[i]
			k.secrets[s.Namespace+"/"+s.Name] = s
			k.snap.Observations = append(k.snap.Observations, secretObservations(s)...)
		}
		if list.Continue == "" {
			return
		}
		opts.Continue = list.Continue
	}
}

// secretObservations reads every data key holding PEM certificates. Private
// keys anywhere in the same Secret are matched against each certificate.
func secretObservations(s *corev1.Secret) []inventory.Observation {
	var keys []crypto.PublicKey
	for _, v := range s.Data {
		keys = append(keys, parsePrivateKeys(v)...)
	}
	var out []inventory.Observation
	for _, name := range sortedKeys(s.Data) {
		v := s.Data[name]
		if !looksLikePEMCert(v) {
			continue
		}
		loc := inventory.Location{Kind: "Secret", Namespace: s.Namespace, Name: s.Name, Key: name}
		out = append(out, observe(parseCerts(v), loc, keys, nil)...)
	}
	return out
}

func (k *Kube) listConfigMaps(ctx context.Context) {
	opts := metav1.ListOptions{Limit: 500}
	for {
		list, err := k.Client.CoreV1().ConfigMaps(k.Namespace).List(ctx, opts)
		if err != nil {
			k.warn("list configmaps: %v", err)
			return
		}
		for _, cm := range list.Items {
			data := map[string][]byte{}
			for key, v := range cm.Data {
				data[key] = []byte(v)
			}
			for key, v := range cm.BinaryData {
				data[key] = v
			}
			for _, name := range sortedKeys(data) {
				if !looksLikePEMCert(data[name]) {
					continue
				}
				certs := parseCerts(data[name])
				if len(certs) == 0 {
					continue
				}
				k.snap.Observations = append(k.snap.Observations, inventory.Observation{
					Certs:    certs,
					Location: inventory.Location{Kind: "ConfigMap", Namespace: cm.Namespace, Name: cm.Name, Key: name},
				})
			}
		}
		if list.Continue == "" {
			return
		}
		opts.Continue = list.Continue
	}
}

// clientConfig is the part of a webhook / APIService / CRD conversion config
// that says whom to call and which CAs to trust.
type clientConfig struct {
	caBundle   []byte
	service    *serviceRef
	url        string
	skipVerify bool
	fieldPath  string // where the caBundle lives, for the report
}

type serviceRef struct{ namespace, name string }

func (k *Kube) webhooks(ctx context.Context) {
	vs, err := k.Client.AdmissionregistrationV1().ValidatingWebhookConfigurations().List(ctx, metav1.ListOptions{})
	if err != nil {
		k.warn("list validatingwebhookconfigurations: %v", err)
	} else {
		for _, cfg := range vs.Items {
			for i, w := range cfg.Webhooks {
				k.consumer(ctx, "ValidatingWebhookConfiguration", "", cfg.Name, w.Name, webhookClientConfig(w.ClientConfig, i))
			}
		}
	}
	ms, err := k.Client.AdmissionregistrationV1().MutatingWebhookConfigurations().List(ctx, metav1.ListOptions{})
	if err != nil {
		k.warn("list mutatingwebhookconfigurations: %v", err)
	} else {
		for _, cfg := range ms.Items {
			for i, w := range cfg.Webhooks {
				k.consumer(ctx, "MutatingWebhookConfiguration", "", cfg.Name, w.Name, webhookClientConfig(w.ClientConfig, i))
			}
		}
	}
}

func webhookClientConfig(cc admissionv1.WebhookClientConfig, i int) clientConfig {
	out := clientConfig{caBundle: cc.CABundle, fieldPath: fmt.Sprintf("webhooks[%d].clientConfig.caBundle", i)}
	if cc.Service != nil {
		out.service = &serviceRef{cc.Service.Namespace, cc.Service.Name}
	}
	if cc.URL != nil {
		out.url = *cc.URL
	}
	return out
}

func (k *Kube) apiServices(ctx context.Context) {
	list, err := k.Dynamic.Resource(apiServiceGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		k.warn("list apiservices: %v", err)
		return
	}
	for _, item := range list.Items {
		svc, found, _ := unstructured.NestedStringMap(item.Object, "spec", "service")
		if !found {
			continue // served by the kube-apiserver itself, no TLS hop
		}
		cc := clientConfig{
			caBundle:  nestedBytes(item.Object, "spec", "caBundle"),
			service:   &serviceRef{svc["namespace"], svc["name"]},
			fieldPath: "spec.caBundle",
		}
		cc.skipVerify, _, _ = unstructured.NestedBool(item.Object, "spec", "insecureSkipTLSVerify")
		k.consumer(ctx, "APIService", "", item.GetName(), "", cc)
	}
}

func (k *Kube) crdConversions(ctx context.Context) {
	list, err := k.Dynamic.Resource(crdGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		k.warn("list customresourcedefinitions: %v", err)
		return
	}
	for _, item := range list.Items {
		strategy, _, _ := unstructured.NestedString(item.Object, "spec", "conversion", "strategy")
		if strategy != "Webhook" {
			continue
		}
		base := []string{"spec", "conversion", "webhook", "clientConfig"}
		cc := clientConfig{
			caBundle:  nestedBytes(item.Object, append(base, "caBundle")...),
			fieldPath: "spec.conversion.webhook.clientConfig.caBundle",
		}
		if svc, found, _ := unstructured.NestedStringMap(item.Object, append(base, "service")...); found {
			cc.service = &serviceRef{svc["namespace"], svc["name"]}
		}
		cc.url, _, _ = unstructured.NestedString(item.Object, append(base, "url")...)
		k.consumer(ctx, "CustomResourceDefinition", "", item.GetName(), "conversion", cc)
	}
}

// nestedBytes reads a []byte field from unstructured JSON, where it is base64.
func nestedBytes(obj map[string]any, fields ...string) []byte {
	s, found, _ := unstructured.NestedString(obj, fields...)
	if !found || s == "" {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

// consumer records a CA bundle and the binding to the server it protects.
func (k *Kube) consumer(ctx context.Context, kind, ns, name, detail string, cc clientConfig) {
	c := &inventory.Consumer{Kind: kind, Namespace: ns, Name: name, Detail: detail, SkipsVerification: cc.skipVerify}
	if len(cc.caBundle) == 0 {
		c.UsesSystemRoots = !cc.skipVerify
	} else if certs := parseCerts(cc.caBundle); len(certs) > 0 {
		k.snap.Observations = append(k.snap.Observations, inventory.Observation{
			Certs:    certs,
			Location: inventory.Location{Kind: kind, Namespace: ns, Name: name, Key: cc.fieldPath},
			Consumer: c,
		})
	} else {
		k.warn("%s: caBundle holds no parseable certificate", c)
	}

	b := inventory.Binding{Consumer: c}
	switch {
	case cc.service != nil:
		// The kube-apiserver dials <service>.<namespace>.svc and checks the
		// serving certificate against that name.
		b.ServerName = cc.service.name + "." + cc.service.namespace + ".svc"
		found := k.servedBy(ctx, cc.service.namespace, cc.service.name)
		b.Candidates, b.Note = found.chains, found.note
	case cc.url != "":
		u, err := url.Parse(cc.url)
		if err == nil {
			b.ServerName = u.Hostname()
		}
		b.Note = "calls a URL outside the cluster; its serving certificate is not visible through the API"
	default:
		return
	}
	k.snap.Bindings = append(k.snap.Bindings, b)
}

// servedBy finds the certificates a Service's pods mount from Secrets: the
// serving certificate the kube-apiserver will be shown.
func (k *Kube) servedBy(ctx context.Context, ns, name string) serviceLookup {
	key := ns + "/" + name
	if got, ok := k.served[key]; ok {
		return got
	}
	res := k.lookupService(ctx, ns, name)
	k.served[key] = res
	return res
}

func (k *Kube) lookupService(ctx context.Context, ns, name string) serviceLookup {
	svc, err := k.Client.CoreV1().Services(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return serviceLookup{note: fmt.Sprintf("service %s/%s: %v", ns, name, err)}
	}
	if len(svc.Spec.Selector) == 0 {
		return serviceLookup{note: "service has no selector, so its pods cannot be found"}
	}
	pods, err := k.Client.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: labels.SelectorFromSet(svc.Spec.Selector).String()})
	if err != nil {
		return serviceLookup{note: fmt.Sprintf("list pods: %v", err)}
	}
	if len(pods.Items) == 0 {
		return serviceLookup{note: "service selects no pods"}
	}
	names := map[string]bool{}
	for _, p := range pods.Items {
		for _, v := range p.Spec.Volumes {
			if v.Secret != nil {
				names[v.Secret.SecretName] = true
			}
			if v.Projected != nil {
				for _, src := range v.Projected.Sources {
					if src.Secret != nil {
						names[src.Secret.Name] = true
					}
				}
			}
		}
	}
	var res serviceLookup
	for _, sn := range sortedKeys(names) {
		s, ok := k.secrets[ns+"/"+sn]
		if !ok {
			s, err = k.Client.CoreV1().Secrets(ns).Get(ctx, sn, metav1.GetOptions{})
			if err != nil {
				continue
			}
		}
		for _, dk := range sortedKeys(s.Data) {
			certs := parseCerts(s.Data[dk])
			if len(certs) == 0 || certs[0].IsCA {
				continue
			}
			res.chains = append(res.chains, inventory.ServedChain{
				Location: inventory.Location{Kind: "Secret", Namespace: ns, Name: sn, Key: dk},
				Chain:    certs,
			})
		}
	}
	if len(res.chains) == 0 {
		res.note = "the service's pods mount no Secret holding a serving certificate (it may be generated in memory or come from a CSI driver)"
	}
	return res
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
