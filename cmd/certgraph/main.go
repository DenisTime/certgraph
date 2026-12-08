// Command certgraph inventories the certificates and trust relationships in a
// Kubernetes cluster, flags what will break, and shows the impact of rotating a CA.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/DenisTime/certgraph/internal/analyze"
	"github.com/DenisTime/certgraph/internal/inventory"
	"github.com/DenisTime/certgraph/internal/render"
	"github.com/DenisTime/certgraph/internal/source"
)

var version = "dev"

const usage = `certgraph: map every certificate and trust relationship in a Kubernetes cluster.

Usage:
  certgraph scan   [flags]          inventory, findings, certificate tree
  certgraph impact [flags] <cert>   what breaks if <cert> is rotated
                                    (<cert> = fingerprint prefix or subject text)
  certgraph version

Sources (combine freely):
  --kubeconfig, --context    cluster to scan (default: current context)
  -n, --namespace            limit Secrets and ConfigMaps to one namespace
  --files PATH               also read PEM files, e.g. /etc/kubernetes/pki (repeatable)
  --no-cluster               do not contact a cluster (use with --files)

Output:
  -o text|json|dot|mermaid|cbom   (impact supports text|json)
  --warn 30d                 flag certificates expiring within this window
  --fail-on high             exit 2 if any finding is at least this severe (for CI)

Exit status: 0 ok, 1 error, 2 findings at or above --fail-on.
`

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

type options struct {
	kubeconfig, context, namespace string
	files                          stringList
	noCluster                      bool
	output                         string
	warn                           string
	failOn                         string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	render.Version = version
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 1
	}
	cmd, args := args[0], args[1:]
	switch cmd {
	case "version", "--version":
		fmt.Fprintln(stdout, "certgraph", version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	case "scan", "impact":
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usage)
		return 1
	}

	var o options
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	fs.StringVar(&o.kubeconfig, "kubeconfig", "", "path to kubeconfig")
	fs.StringVar(&o.context, "context", "", "kubeconfig context")
	fs.StringVar(&o.namespace, "namespace", "", "namespace for Secrets/ConfigMaps (default: all)")
	fs.StringVar(&o.namespace, "n", "", "shorthand for --namespace")
	fs.Var(&o.files, "files", "PEM file or directory to read (repeatable)")
	fs.BoolVar(&o.noCluster, "no-cluster", false, "do not contact a cluster")
	fs.StringVar(&o.output, "o", "text", "output format")
	fs.StringVar(&o.warn, "warn", "30d", "expiry warning window")
	fs.StringVar(&o.failOn, "fail-on", "", "exit 2 at this severity or worse")
	// Allow flags after the positional argument: certgraph impact my-ca -o json
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 1
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}

	warn, err := parseWindow(o.warn)
	if err != nil {
		fmt.Fprintln(stderr, "--warn:", err)
		return 1
	}
	var failOn *analyze.Severity
	if o.failOn != "" {
		s, err := analyze.ParseSeverity(o.failOn)
		if err != nil {
			fmt.Fprintln(stderr, "--fail-on:", err)
			return 1
		}
		failOn = &s
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	snap, err := collect(ctx, o)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	now := time.Now()
	g := inventory.Build(snap)
	findings := analyze.Run(g, snap.Bindings, analyze.Options{Now: now, WarnWithin: warn})
	report := render.Report{Graph: g, Findings: findings, Warnings: snap.Warnings, Now: now}

	if cmd == "impact" {
		if len(positional) != 1 {
			fmt.Fprintln(stderr, "impact needs exactly one certificate (fingerprint prefix or subject text)")
			return 1
		}
		target, err := g.Find(positional[0])
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		imp := g.ImpactOf(target)
		switch o.output {
		case "text":
			render.ImpactText(stdout, g, imp, now)
		case "json":
			err = render.ImpactJSON(stdout, imp)
		default:
			fmt.Fprintf(stderr, "impact does not support -o %s\n", o.output)
			return 1
		}
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		return 0
	}

	if len(positional) > 0 {
		fmt.Fprintf(stderr, "scan takes no arguments, got %q\n", positional)
		return 1
	}
	switch o.output {
	case "text":
		render.Text(stdout, report)
	case "json":
		err = render.JSON(stdout, report)
	case "dot":
		render.DOT(stdout, report)
	case "mermaid":
		render.Mermaid(stdout, report)
	case "cbom":
		err = render.CBOM(stdout, report)
	default:
		fmt.Fprintf(stderr, "unknown output %q\n", o.output)
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if failOn != nil {
		for _, f := range findings {
			if f.Severity >= *failOn {
				return 2
			}
		}
	}
	return 0
}

// collect runs every requested source and merges the results.
func collect(ctx context.Context, o options) (*inventory.Snapshot, error) {
	if o.noCluster && len(o.files) == 0 {
		return nil, errors.New("--no-cluster needs at least one --files path")
	}
	snap := &inventory.Snapshot{}
	if len(o.files) > 0 {
		s, err := source.Files(o.files)
		if err != nil {
			return nil, err
		}
		merge(snap, s)
	}
	if o.noCluster {
		return snap, nil
	}

	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if o.kubeconfig != "" {
		rules.ExplicitPath = o.kubeconfig
	}
	cc := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{CurrentContext: o.context})
	raw, err := cc.RawConfig()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig: %w", err)
	}
	ctxName := raw.CurrentContext
	if o.context != "" {
		ctxName = o.context
	}
	cfg, err := cc.ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("kubeconfig: %w (use --no-cluster --files to scan files only)", err)
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}

	merge(snap, source.APIServer(ctx, cfg, ctxName))
	merge(snap, (&source.Kube{Client: cs, Dynamic: dyn, Namespace: o.namespace}).Discover(ctx))
	return snap, nil
}

func merge(dst, src *inventory.Snapshot) {
	dst.Observations = append(dst.Observations, src.Observations...)
	dst.Bindings = append(dst.Bindings, src.Bindings...)
	dst.Warnings = append(dst.Warnings, src.Warnings...)
}

// parseWindow accepts Go durations (720h) and whole days (30d).
func parseWindow(s string) (time.Duration, error) {
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(d)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid number of days %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}
