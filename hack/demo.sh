#!/usr/bin/env bash
# Builds a kind cluster with a realistic PKI and a few planted problems, then
# runs certgraph against it.
#
#   hack/demo.sh up       create the cluster and install everything
#   hack/demo.sh scan     run certgraph (pass extra flags after "scan")
#   hack/demo.sh down     delete the cluster
#
# certgraph and kubectl run inside the kind node with `docker exec`, so the
# demo also works where the host cannot reach published Docker ports (some
# VPNs block them). It also lets certgraph read the node's kubeadm PKI files.
set -euo pipefail

CLUSTER=certgraph-demo
NODE=$CLUSTER-control-plane
CERT_MANAGER_VERSION=${CERT_MANAGER_VERSION:-v1.21.3}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$ROOT/.demo

k() { docker exec -i "$NODE" kubectl --kubeconfig /etc/kubernetes/admin.conf "$@"; }

build() {
  mkdir -p "$WORK"
  CGO_ENABLED=0 GOOS=linux go build -o "$WORK/certgraph" "$ROOT/cmd/certgraph"
  docker cp "$WORK/certgraph" "$NODE:/usr/local/bin/certgraph" >/dev/null
}

up() {
  if ! kind get clusters | grep -qx "$CLUSTER"; then
    mkdir -p "$WORK"
    # Own kubeconfig file: never touch the user's KUBECONFIG.
    kind create cluster --name "$CLUSTER" --kubeconfig "$WORK/kubeconfig" --wait 120s
  fi
  # Some hosts set arp_ignore=2, which breaks pod networking inside kind.
  docker exec "$NODE" sysctl -qw net.ipv4.conf.all.arp_ignore=0

  echo "--- cert-manager $CERT_MANAGER_VERSION"
  curl -fsSL "https://github.com/cert-manager/cert-manager/releases/download/$CERT_MANAGER_VERSION/cert-manager.yaml" | k apply -f - >/dev/null
  k -n cert-manager rollout status deploy/cert-manager-webhook --timeout=180s

  echo "--- in-cluster PKI"
  # The cert-manager webhook can take a few seconds to accept calls after rollout.
  for i in $(seq 1 30); do
    k apply -f - <"$ROOT/hack/demo/cert-manager-pki.yaml" >/dev/null 2>&1 && break
    sleep 2
  done
  k wait --for=condition=Ready certificate --all -A --timeout=120s

  echo "--- planted problems"
  go run "$ROOT/hack/demo/gen" "$WORK/certs"
  k create namespace legacy --dry-run=client -o yaml | k apply -f - >/dev/null
  # Not /tmp: it is a tmpfs in kind nodes, and docker cp writes beneath it.
  docker exec "$NODE" rm -rf /root/demo-certs
  docker cp "$WORK/certs" "$NODE:/root/demo-certs" >/dev/null
  docker exec "$NODE" sh -c '
    k="kubectl --kubeconfig /etc/kubernetes/admin.conf"
    $k create namespace policy --dry-run=client -o yaml | $k apply -f - >/dev/null
    $k -n policy create secret tls policy-webhook-tls --cert=/root/demo-certs/policy-webhook.crt --key=/root/demo-certs/policy-webhook.key --dry-run=client -o yaml | $k apply -f - >/dev/null
    $k -n legacy create secret tls billing-tls --cert=/root/demo-certs/legacy-app.crt --key=/root/demo-certs/legacy-app.key --dry-run=client -o yaml | $k apply -f - >/dev/null'
  bundle=$(base64 -w0 <"$WORK/certs/policy-ca-old.crt")
  sed "s|CA_BUNDLE_PLACEHOLDER|$bundle|" "$ROOT/hack/demo/policy-webhook.yaml" | k apply -f - >/dev/null
  k -n policy rollout status deploy/policy-webhook --timeout=120s
  build
  echo "ready: run hack/demo.sh scan"
}

scan() {
  build
  docker exec "$NODE" certgraph scan --kubeconfig /etc/kubernetes/admin.conf --files /etc/kubernetes/pki --files /var/lib/kubelet/pki "$@"
}

impact() {
  build
  docker exec "$NODE" certgraph impact --kubeconfig /etc/kubernetes/admin.conf --files /etc/kubernetes/pki --files /var/lib/kubelet/pki "$@"
}

down() { kind delete cluster --name "$CLUSTER" --kubeconfig "$WORK/kubeconfig"; rm -rf "$WORK"; }

cmd=${1:-}
shift || true
case "$cmd" in
  up) up ;;
  scan) scan "$@" ;;
  impact) impact "$@" ;;
  down) down ;;
  *) echo "usage: $0 up|scan [flags]|impact <cert> [flags]|down" >&2; exit 1 ;;
esac
