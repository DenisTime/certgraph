# certgraph

[![ci](https://github.com/DenisTime/certgraph/actions/workflows/ci.yml/badge.svg)](https://github.com/DenisTime/certgraph/actions/workflows/ci.yml)

**Map every certificate and trust relationship in a Kubernetes cluster. Find what will break before it breaks.**

`certgraph` finds every X.509 certificate a cluster holds: TLS Secrets, CA bundles in ConfigMaps,
webhook / APIService / CRD-conversion `caBundle`s, the API server's live serving chain, kubeconfig
credentials, and the kubeadm and kubelet PKI on disk. It then builds a graph of **who signed what**
and **who trusts whom**. On top of that graph it answers the questions certificate outages are made of:

- Will the API server actually accept the certificate this webhook serves?
- Which certificates are about to expire, and is that normal for a 1-hour cert, or a renewal that silently failed?
- If I rotate this CA, what has to be re-issued, and which bundles have to change?
- Where are CA private keys sitting in Secrets?
- What is our cryptographic inventory for post-quantum migration? It exports a **CycloneDX CBOM**.

```
$ certgraph scan
certgraph: 23 certificates (9 CAs), 4 trust consumers, scanned 2026-12-08 15:51 UTC
keys: RSA-2048 ×15, ECDSA-P256 ×5, ECDSA-P384 ×2, RSA-1024 ×1 (23 of 23 quantum-vulnerable)

FINDINGS
  critical TRUST_MISMATCH             ValidatingWebhookConfiguration policy (validate.policy.example.com) will reject the
                                      server at policy-webhook.policy.svc: Secret policy/policy-webhook-tls [tls.crt]:
                                      x509: certificate signed by unknown authority (possibly because of "x509: ECDSA
                                      verification failure" while trying to verify candidate authority certificate
                                      "policy-webhook-ca")
  high     WEAK_KEY                   "billing.legacy.svc" uses a 1024-bit RSA key (minimum 2048)
  high     WEAK_SIGNATURE             "billing.legacy.svc" is signed with SHA1-RSA; modern clients (including Go) reject
                                      it
  medium   CA_KEY_EXPOSED             the private key of CA "cert-manager-webhook-ca" is stored in Secret
                                      cert-manager/cert-manager-webhook-ca: anyone who can read that object can issue
                                      certificates under this CA; 2 consumer(s) trust this CA
  medium   CA_KEY_EXPOSED             the private key of CA "platform-root-ca" is stored in Secret
                                      cert-manager/platform-root-ca: anyone who can read that object can issue
                                      certificates under this CA
  medium   CA_KEY_EXPOSED             the private key of CA "platform-intermediate-ca" is stored in Secret
                                      cert-manager/platform-intermediate-ca: anyone who can read that object can issue
                                      certificates under this CA
  medium   OUTLIVES_ISSUER            "billing.legacy.svc" is valid until 2028-12-07 but its issuer "legacy-billing-ca"
                                      expires 2027-02-06; the chain breaks 670 days early
  ...

CERTIFICATES
platform-root-ca  [root · ECDSA-P384 · expires 2036-12-05 (3649d) · 2f9cb13e0c4c]  ⚠ medium
    in Secret cert-manager/platform-intermediate-ca [ca.crt], Secret cert-manager/platform-root-ca [ca.crt], Secret cert-manager/platform-root-ca [tls.crt], +2 more
└─ platform-intermediate-ca  [intermediate · ECDSA-P256 · expires 2029-12-07 (1094d) · 54b328392afe]  ⚠ medium
       in Secret cert-manager/platform-intermediate-ca [tls.crt], Secret shop/checkout-tls [tls.crt], Secret shop/payments-tls [tls.crt]
   ├─ checkout.shop.svc  [leaf · ECDSA-P256 · expires 2027-03-08 (89d) · 70635191e5cd]
   │      in Secret shop/checkout-tls [tls.crt]
   └─ payments.shop.svc  [leaf · ECDSA-P256 · expires 2026-12-08 (0d) · 59272ee0bdf2]
          in Secret shop/payments-tls [tls.crt]
kubernetes  [root · RSA-2048 · expires 2036-12-05 (3649d) · c2050e7e8cc5]
    in File /etc/kubernetes/pki/ca.crt, Kubeconfig kubernetes-admin@certgraph-demo [certificate-authority], ConfigMap */kube-root-ca.crt ×9, +1 more
├─ kube-apiserver  [leaf · RSA-2048 · expires 2027-12-08 (364d) · 9bd5fe7f52bf]
│      in File /etc/kubernetes/pki/apiserver.crt, Endpoint certgraph-demo-control-plane:6443
...
```

This output comes from the [demo cluster](#try-it-in-5-minutes). The webhook, the 1024-bit key and the
short-lived CA were planted there on purpose. Note that `payments.shop.svc`, which expires within the hour,
is *not* flagged: it is a 1-hour certificate in the healthy part of its life (see
[lifetime-aware expiry](#design-decisions)).

## Why

Certificate lifetimes are shrinking fast. Under CA/Browser Forum ballot SC-081, the maximum lifetime of a
public TLS certificate drops to 200 days (since March 2026), then 100 days (March 2027), then 47 days
(March 2029). Inside clusters, cert-manager and service meshes already issue certificates that live for hours.
Renewal is no longer an occasional task. It is constant, automated, and only as good as your view of
what depends on what.

Separately, NIST IR 8547 (draft) plans to deprecate RSA and elliptic-curve cryptography at the 112-bit level
after 2030 and disallow it after 2035. Post-quantum migration starts with an inventory: you cannot replace what
you cannot list.

Most tools in this space are expiry exporters: they read Secrets and alert on `notAfter`. But many certificate
outages are not "nobody knew it expired". They are "the CA was rotated and one bundle wasn't",
"the chain was valid but the intermediate wasn't sent", or "the leaf outlived the CA". Those are properties
of the **graph**, not of any one certificate.

## What it checks

| Code | Severity | What it means |
|---|---|---|
| `TRUST_MISMATCH` | critical | A webhook / APIService / CRD conversion / kubeconfig will **reject** the certificate it is going to be served. certgraph runs the same path validation the client runs: the consumer's `caBundle` as roots, only the intermediates the server sends, the exact hostname dialed (`svc.ns.svc`). |
| `EXPIRED` | critical / high | Expired. Critical if it is still served or trusted. |
| `EXPIRING_SOON` | high / medium | Remaining life is under `--warn` **and** under 1/3 of its lifetime, i.e. past the point where automated renewal should have replaced it. |
| `WEAK_KEY` | high | RSA < 2048, curves < 256 bits, DSA. |
| `WEAK_SIGNATURE` | high | MD5 / SHA-1 signatures. Not raised for a root's self-signature, which is never verified. |
| `TLS_VERIFICATION_DISABLED` | medium | `insecureSkipTLSVerify` on an APIService (or kubeconfig). |
| `CA_KEY_EXPOSED` | medium / info | A CA's private key sits in a Secret (anyone who can read it can mint trusted certs) or on disk. |
| `OUTLIVES_ISSUER` | medium | Valid past its issuer's expiry, so the chain breaks early. Suppressed if a renewed issuer covers it. |
| `NOT_YET_VALID` | medium | `notBefore` in the future: clock skew or pre-issued. |
| `LEAF_IN_TRUST_BUNDLE` | low | A consumer pins a leaf instead of a CA, so leaf and bundle must be rotated in lockstep. |
| `SERVING_CERT_UNKNOWN` / `SYSTEM_ROOTS_UNCHECKED` | info | certgraph could not see what will be served (in-memory certs, external URL) or the consumer uses system roots. Reported, never guessed. |

## Rotation impact

```
$ certgraph impact platform-root-ca
Rotating "platform-root-ca" [root · 2f9cb13e0c4c · expires 2036-12-05 (3649d)]

Copies of it to replace (5)
  Secret cert-manager/platform-intermediate-ca [ca.crt]
  Secret cert-manager/platform-root-ca [ca.crt]
  Secret cert-manager/platform-root-ca [tls.crt]
  Secret shop/checkout-tls [ca.crt]
  Secret shop/payments-tls [ca.crt]

Must be re-issued: no other issuer left (3)
  platform-intermediate-ca [intermediate · 54b328392afe]
      in Secret cert-manager/platform-intermediate-ca [tls.crt], Secret shop/checkout-tls [tls.crt], Secret shop/payments-tls [tls.crt]
  checkout.shop.svc [leaf · 70635191e5cd]
      in Secret shop/checkout-tls [tls.crt]
  payments.shop.svc [leaf · 59272ee0bdf2]
      in Secret shop/payments-tls [tls.crt]

CA bundles to update (0)
```

`impact` understands cross-signing and same-key renewal. A certificate that also verifies against an issuer
*outside* the rotated set is listed as **surviving** rather than "must be re-issued", because that is how
zero-downtime CA rotations work.

## Outputs

| `-o` | For |
|---|---|
| `text` (default) | Humans: findings, the certificate tree, the trust table |
| `json` | Scripts and dashboards |
| `dot` / `mermaid` | Diagrams (Graphviz, or paste Mermaid straight into a GitHub issue) |
| `cbom` | A **CycloneDX 1.6 CBOM**: certificates, public keys and algorithms as linked cryptographic assets, with classical and NIST quantum security levels. Validated against the official 1.6 JSON schema. |

`--fail-on high` makes `scan` exit with code 2 when a finding is that severe or worse, for CI and admission
pipelines.

## Try it in 5 minutes

Needs Docker, Go and [kind](https://kind.sigs.k8s.io/).

```sh
hack/demo.sh up        # kind + cert-manager + a root/intermediate PKI + planted faults
hack/demo.sh scan      # the output above
hack/demo.sh impact platform-root-ca
hack/demo.sh scan -o mermaid
hack/demo.sh down
```

The demo runs certgraph *inside* the kind node (`docker exec`). That way it can also read
`/etc/kubernetes/pki` and `/var/lib/kubelet/pki`, and it works even where the host cannot reach Docker's
published ports.

Against your own cluster:

```sh
go install github.com/DenisTime/certgraph/cmd/certgraph@latest
certgraph scan                          # current kubeconfig context
certgraph scan --context prod -o cbom > cbom.json
certgraph scan --no-cluster --files /etc/kubernetes/pki   # on a control-plane node
```

certgraph only reads. [`deploy/rbac.yaml`](deploy/rbac.yaml) is the read-only ClusterRole it needs. It must
read Secrets to find certificates. Private keys are only compared in memory with the certificate next to them
(to answer "is this the CA's key?"). They are never printed or stored.

## How it works

```mermaid
flowchart LR
  subgraph sources
    K[Kubernetes API<br/>Secrets · ConfigMaps · webhooks<br/>APIServices · CRDs]
    E[API server endpoint<br/>TLS handshake]
    F[Files<br/>kubeadm / kubelet PKI]
  end
  K & E & F --> S[Snapshot<br/>observations + bindings]
  S --> G[Graph<br/>dedupe by SHA-256<br/>signature-verified issuer edges<br/>trust edges]
  G --> A[Analysis<br/>findings]
  G --> I[Impact query]
  A & G --> R[text · json · dot · mermaid · CBOM]
```

- **Sources** emit *observations* ("these certs are at this location", or "this consumer trusts these CAs") and
  *bindings* ("this consumer will connect to that server name, which serves these chains"). To find what a
  webhook serves, certgraph follows `Service → selector → Pods → mounted Secrets`.
- **The graph** deduplicates certificates by the SHA-256 of their DER encoding. One CA copied into twelve
  namespaces is one node with twelve locations.
- **Analysis** is pure: graph plus clock in, findings out. It is fully unit-tested with in-memory PKIs.

## Design decisions

These are the parts I would want a reviewer to push on.

- **Issuer edges are verified, never matched by name.** A candidate issuer must have the child's issuer DN as
  its subject, be allowed to sign (basicConstraints cA, keyCertSign), and **verify the signature**. A re-keyed CA
  keeps its name, and so does an attacker's. The `TRUST_MISMATCH` above is exactly that: two CAs named
  `policy-webhook-ca` with different keys.
- **SHA-1 doesn't make edges disappear.** Go's `CheckSignatureFrom` rejects SHA-1. A naive graph would show a
  SHA-1 leaf as an orphan and hide the very problem to report. certgraph re-checks with the same CA constraints
  plus the lower-level `CheckSignature`, keeps the edge, and marks it insecure.
- **Self-signed certs never get issuers.** Two self-signed certs with the same subject and key (a CA renewed with
  the same key) verify each other's signatures. Without this rule they form a cycle, and rotating one
  "re-issues" the other.
- **Lifetime-aware expiry.** A fixed "expires within 30 days" rule flags every short-lived certificate forever.
  cert-manager renews at about 2/3 of the lifetime by default, so certgraph warns at `min(--warn, lifetime/3)`.
  A 1-hour cert with 50 minutes left is fine. One with 10 minutes left means renewal is broken.
- **Private keys are matched per certificate.** A `tls.crt` holding `[leaf, intermediate]` next to the leaf's
  key must not report the intermediate's key as exposed. Keys are compared by public key, not by file or field
  name.
- **Binding checks replay the client, not an idealised client.** The kube-apiserver does not fetch missing
  intermediates (no AIA chasing) and dials `svc.ns.svc`. So certgraph only uses the intermediates in the served
  Secret, and that exact name.
- **Unknown stays unknown.** If certgraph cannot see what a webhook serves (cert generated in memory, external
  URL, system roots), it says so at `info` instead of guessing.

## Limitations and roadmap

- [ ] In-cluster mode: a Deployment exposing Prometheus metrics and OpenTelemetry traces for each scan
- [ ] More sources: Ingress/Gateway endpoints via TLS probes, service-mesh roots (Istio, Linkerd), trust-manager `Bundle`s, PKCS#12/JKS keystores
- [ ] Probe webhooks live (from inside the cluster) instead of inferring the serving cert from mounted Secrets
- [ ] CRL / OCSP awareness, and name-constraint checks in bindings
- [ ] Persist snapshots and diff them over time ("what changed in our PKI since last week?")

## Development

```sh
make test   # unit tests with in-memory PKIs and fake Kubernetes clients
make lint   # go vet + golangci-lint
```

CI runs the unit tests, then builds the demo cluster on kind and asserts that every planted fault is found
and the healthy short-lived certificate is not flagged.

## License

[MIT](LICENSE)
