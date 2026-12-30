// Package cli turns command-line arguments into questions for the engine and prints the answers.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	corev1 "k8s.io/api/core/v1"

	"github.com/CDimonaco/varco/internal/kube"
	"github.com/CDimonaco/varco/pkg/engine"
)

// Exit codes.
const (
	exitReachable    = 0
	exitNotReachable = 1
	exitError        = 2
	exitUndetermined = 3
)

// The output formats of -o.
const (
	outputText = "text"
	outputJSON = "json"
)

// canReachArgs is the number of positional arguments of can-reach: source and destination.
const canReachArgs = 2

// Run executes the command line in args, without the program name, writing the answer to stdout
// and diagnostics to stderr, and returns the process exit code. name is the program name: when
// it starts with "kubectl-" the binary runs as a kubectl plugin and usage shows "kubectl varco".
// run is the function used to call kubectl.
func Run(name string, args []string, stdout, stderr io.Writer, run kube.Runner) int {
	opts := &options{output: outputText}
	code := exitReachable

	root := &cobra.Command{
		Use:   "kubectl-varco",
		Short: "Tell which pods can reach which according to NetworkPolicies",
		// cobra prints the display name in usage lines; a plugin is invoked as "kubectl varco".
		Annotations:       map[string]string{cobra.CommandDisplayNameAnnotation: displayName(name)},
		SilenceErrors:     true,
		SilenceUsage:      true,
		CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
	}
	canReach := &cobra.Command{
		Use:   "can-reach <source> <destination>",
		Short: "Tell whether a source can open a connection to a destination",
		Long: `Tell whether a source can open a connection to a destination according to the
NetworkPolicies declared in the cluster, with the source egress side and the destination
ingress side explained separately.

A source or destination is pod/NAME, deployment/NAME, statefulset/NAME, daemonset/NAME,
replicaset/NAME, job/NAME (short names po, deploy, sts, ds, rs accepted) or ip/ADDRESS[/PREFIX].
A destination can also be service/NAME (svc).

Exit codes: 0 reachable, 1 not reachable or partially reachable, 2 error, 3 undetermined.`,
		Args: cobra.ExactArgs(canReachArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			var err error
			code, err = runCanReach(cmd.Context(), opts, cmd.Flags(), args, stdout, run)

			return err
		},
	}
	opts.bind(canReach.Flags())
	root.AddCommand(canReach)
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)

	if err := root.ExecuteContext(context.Background()); err != nil {
		// Every failure is printed once, here, in one shape: cobra's own messages included.
		var cliErr *cliError
		if !errors.As(err, &cliErr) {
			cliErr = &cliError{code: codeUsage, message: err.Error()}
		}
		// pflag stops at the first bad flag, so -o may not be parsed yet: look for it in args.
		output := opts.output
		if wantsJSON(args) {
			output = outputJSON
		}
		report(cliErr, output, stdout, stderr)

		return exitError
	}

	return code
}

// wantsJSON reports whether args ask for JSON output, read directly from the arguments so the
// error document is printed even when flag parsing failed before reaching -o.
func wantsJSON(args []string) bool {
	for i, a := range args {
		switch a {
		case "--":
			return false
		case "-o", "--output":
			if i+1 < len(args) && args[i+1] == outputJSON {
				return true
			}
		case "-ojson", "-o=json", "--output=json":
			return true
		}
	}

	return false
}

func displayName(name string) string {
	if strings.HasPrefix(filepath.Base(name), "kubectl-") {
		return "kubectl varco"
	}

	return "kubectl-varco"
}

// options are the can-reach flags.
type options struct {
	namespace            string
	toNamespace          string
	port                 string
	output               string
	filenames            []string
	withoutPolicy        []string
	withoutClusterPolicy []string
}

// kubectlFlagNames are the kubectl global flags that choose the cluster and the identity, passed
// to every kubectl call unchanged, grouped by type. Logging and profiling flags of
// kubectl are not passed.
type kubectlFlagNames struct {
	values []string
	bools  []string
	arrays []string
}

func connectionFlags() kubectlFlagNames {
	return kubectlFlagNames{
		values: []string{
			"kubeconfig", "context", "cluster", "user", "server", "token", "username", "password", "as", "as-uid",
			"certificate-authority", "client-certificate", "client-key", "tls-server-name", "proxy-url",
			"request-timeout", "cache-dir", "kuberc",
		},
		bools:  []string{"insecure-skip-tls-verify", "disable-compression"},
		arrays: []string{"as-group", "as-user-extra"},
	}
}

func (o *options) bind(fs *pflag.FlagSet) {
	fs.StringVarP(&o.namespace, "namespace", "n", "", "source namespace (default: the context namespace)")
	fs.StringVar(&o.toNamespace, "to-namespace", "", "destination namespace (default: the source namespace)")
	fs.StringVar(
		&o.port,
		"port",
		"",
		"destination port as PORT[/PROTOCOL]; the protocol is TCP, UDP or SCTP and defaults to TCP. "+
			"Without it the answer lists the reachable ports; a Service destination needs it",
	)
	fs.StringVarP(&o.output, "output", "o", outputText, "output format: text or json")
	fs.StringArrayVarP(&o.filenames, "filename", "f", nil,
		"unapplied manifest file or directory to evaluate on top of the cluster, repeatable; never sent to it")
	fs.StringArrayVar(&o.withoutPolicy, "without-policy", nil,
		"NAMESPACE/NAME of a policy to leave out of the evaluation, repeatable")
	fs.StringArrayVar(&o.withoutClusterPolicy, "without-cluster-policy", nil,
		"NAME of a ClusterNetworkPolicy to leave out of the evaluation, repeatable")

	names := connectionFlags()
	for _, name := range names.values {
		if name == "server" {
			fs.StringP(name, "s", "", "passed to kubectl")

			continue
		}
		fs.String(name, "", "passed to kubectl")
	}
	for _, name := range names.bools {
		fs.Bool(name, false, "passed to kubectl")
	}
	for _, name := range names.arrays {
		fs.StringArray(name, nil, "passed to kubectl, repeatable")
	}
}

// kubectlFlags rebuilds, in name order, the connection flags the user set, as kubectl takes them.
func kubectlFlags(fs *pflag.FlagSet) []string {
	names := connectionFlags()
	var out []string
	fs.Visit(func(f *pflag.Flag) {
		switch {
		case slices.Contains(names.arrays, f.Name):
			values, _ := fs.GetStringArray(f.Name)
			for _, v := range values {
				out = append(out, "--"+f.Name+"="+v)
			}
		case slices.Contains(names.values, f.Name), slices.Contains(names.bools, f.Name):
			out = append(out, "--"+f.Name+"="+f.Value.String())
		}
	})

	return out
}

// runCanReach answers one can-reach question and returns the exit code. Input is checked before
// any kubectl call, so a usage error never touches the cluster.
func runCanReach(
	ctx context.Context, opts *options, fs *pflag.FlagSet, args []string, stdout io.Writer, run kube.Runner,
) (int, error) {
	if opts.output != outputText && opts.output != outputJSON {
		return exitError, &cliError{
			code: codeUsage, message: fmt.Sprintf("unknown output format %q, use text or json", opts.output),
		}
	}
	// Without --port the question is which ports are reachable, and the port stays nil.
	var port *engine.Port
	// An empty --port= is a usage error, not a question about every port: a script that passes an
	// empty variable did not mean to ask for the port set.
	if fs.Changed("port") {
		var err error
		if port, err = parsePort(opts.port); err != nil {
			return exitError, err
		}
	}
	src, err := parseTarget(args[0])
	if err != nil {
		return exitError, err
	}
	dst, err := parseTarget(args[1])
	if err != nil {
		return exitError, err
	}
	if err = checkQuery(src, dst, port); err != nil {
		return exitError, err
	}
	if err = checkRemoved(opts.withoutPolicy); err != nil {
		return exitError, err
	}
	if err = checkRemovedCluster(opts.withoutClusterPolicy); err != nil {
		return exitError, err
	}

	flags := kubectlFlags(fs)
	kctx, err := kube.CurrentContext(ctx, run, flags)
	if err != nil {
		return exitError, &cliError{code: codeKubectlFailed, message: err.Error()}
	}
	srcNS := firstNonEmpty(opts.namespace, kctx.Namespace)
	src = inNamespace(src, srcNS)
	dst = inNamespace(dst, firstNonEmpty(opts.toNamespace, srcNS))
	for _, t := range []engine.Target{src, dst} {
		if err = checkNamespace(t); err != nil {
			return exitError, err
		}
	}
	if err = checkRemovedNamespaces(opts.withoutPolicy, src, dst); err != nil {
		return exitError, err
	}

	// Manifests are read before the cluster, so a bad file fails before any cluster read. They
	// are only ever decoded here and never passed to kubectl.
	var overlay engine.Overlay
	if len(opts.filenames) > 0 {
		// Objects without a namespace go where -n points, as with kubectl apply -n.
		if overlay, err = kube.ReadManifests(opts.filenames, srcNS); err != nil {
			return exitError, &cliError{code: codeInvalidManifest, message: err.Error()}
		}
	}
	overlay.Removed = opts.withoutPolicy
	overlay.RemovedCluster = opts.withoutClusterPolicy

	snap, err := kube.Read(ctx, run, flags, kctx, readTargets(src, dst, overlay)...)
	if errors.Is(err, kube.ErrInvalidName) {
		return exitError, &cliError{code: codeUsage, message: err.Error()}
	}
	if err != nil {
		return exitError, &cliError{code: codeKubectlFailed, message: err.Error()}
	}
	return answer(opts, stdout, snap, overlay, engine.Query{Source: src, Destination: dst, Port: port})
}

// answer evaluates q, once or before and after the overlay, prints the result and returns the
// exit code.
func answer(
	opts *options,
	stdout io.Writer,
	snap engine.Snapshot,
	overlay engine.Overlay,
	q engine.Query,
) (int, error) {
	var (
		result engine.Result
		err    error
	)
	if len(opts.filenames) == 0 && len(opts.withoutPolicy) == 0 && len(opts.withoutClusterPolicy) == 0 {
		verdict, evalErr := engine.Evaluate(snap, q)
		if evalErr != nil {
			return exitError, engineError(evalErr, snap, q.Source, q.Destination)
		}
		result = verdict.Result
		err = printVerdict(opts.output, stdout, verdict)
	} else {
		cmp, cmpErr := compare(snap, overlay, q)
		if cmpErr != nil {
			return exitError, cmpErr
		}
		// With an overlay the exit code follows the after verdict.
		result = cmp.After.Result
		err = printComparison(opts.output, stdout, cmp)
	}
	if err != nil {
		// stdout is broken, possibly halfway through a document: report on stderr only.
		return exitError, &cliError{code: codeUsage, message: "write output: " + err.Error(), stderrOnly: true}
	}

	return exitCode(result), nil
}

// readTargets lists the objects to read: the source and destination, and the overlay workloads in
// their namespaces. Whether such a workload exists decides whether the overlay rolls
// it out, replacing its running pods also behind a Service, or adds it.
func readTargets(src, dst engine.Target, overlay engine.Overlay) []engine.Target {
	targets := []engine.Target{src, dst}
	for _, w := range overlay.Workloads {
		t := engine.Target{Kind: w.Kind, Namespace: w.Namespace, Name: w.Name}
		if (t.Namespace == src.Namespace || t.Namespace == dst.Namespace) && !slices.Contains(targets, t) {
			targets = append(targets, t)
		}
	}

	return targets
}

// compare evaluates q on the cluster and on the cluster with the overlay, the engine run twice
// and the verdicts diffed. A target that exists only in the overlay has nothing to evaluate in
// the cluster, so the before side evaluates its template against today's policies, marked not
// deployed.
func compare(snap engine.Snapshot, overlay engine.Overlay, q engine.Query) (engine.Comparison, *cliError) {
	isNewTarget := func(t engine.Target) bool {
		return (t == q.Source || t == q.Destination) && !inSnapshot(snap, t)
	}
	var newTargets engine.Overlay
	for _, w := range overlay.Workloads {
		if isNewTarget(engine.Target{Kind: w.Kind, Namespace: w.Namespace, Name: w.Name}) {
			newTargets.Workloads = append(newTargets.Workloads, w)
		}
	}
	// A new Service in front of pods that run today selects them in the before verdict too.
	for _, svc := range overlay.Services {
		if isNewTarget(engine.Target{Kind: engine.KindService, Namespace: svc.Namespace, Name: svc.Name}) {
			newTargets.Services = append(newTargets.Services, svc)
		}
	}
	beforeSnap, err := engine.ApplyOverlay(snap, newTargets)
	if err != nil {
		return engine.Comparison{}, &cliError{code: codeUsage, message: err.Error()}
	}
	afterSnap, err := engine.ApplyOverlay(snap, overlay)
	if errors.Is(err, engine.ErrPolicyNotFound) {
		return engine.Comparison{}, &cliError{code: codePolicyNotFound, message: err.Error()}
	}
	if err != nil {
		return engine.Comparison{}, &cliError{code: codeUsage, message: err.Error()}
	}

	before, err := engine.Evaluate(beforeSnap, q)
	if err != nil {
		return engine.Comparison{}, engineError(err, beforeSnap, q.Source, q.Destination)
	}
	after, err := engine.Evaluate(afterSnap, q)
	if err != nil {
		return engine.Comparison{}, engineError(err, afterSnap, q.Source, q.Destination)
	}

	return engine.Compare(before, after), nil
}

func printVerdict(output string, w io.Writer, v engine.Verdict) error {
	if output == outputJSON {
		return writeJSON(w, v)
	}

	return writeText(w, v)
}

func printComparison(output string, w io.Writer, c engine.Comparison) error {
	if output == outputJSON {
		return writeComparisonJSON(w, c)
	}

	return writeComparisonText(w, c)
}

func exitCode(r engine.Result) int {
	switch r {
	case engine.ResultReachable:
		return exitReachable
	case engine.ResultNotReachable, engine.ResultPartial:
		return exitNotReachable
	case engine.ResultUndetermined:
		return exitUndetermined
	default:
		return exitError
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}

	return ""
}

func inNamespace(t engine.Target, ns string) engine.Target {
	if t.Kind != engine.KindExternal {
		t.Namespace = ns
	}

	return t
}

// engineError maps an engine error to an error code, naming the target that
// is missing and saying when its read was forbidden.
func engineError(err error, snap engine.Snapshot, targets ...engine.Target) *cliError {
	if !errors.Is(err, engine.ErrTargetNotFound) {
		return &cliError{code: codeUsage, message: err.Error()}
	}
	for _, t := range targets {
		if inSnapshot(snap, t) {
			continue
		}
		forbidden := slices.ContainsFunc(snap.Gaps, func(g engine.Gap) bool {
			return g.Name == t.Name && g.Namespace == t.Namespace && g.Kind == string(t.Kind)
		})
		message := describeTarget(t) + " not found"
		if forbidden {
			message = describeTarget(t) + " could not be read: access is forbidden"
		}

		return &cliError{code: codeTargetNotFound, target: describeTarget(t), message: message}
	}

	return &cliError{code: codeTargetNotFound, message: err.Error()}
}

// inSnapshot reports whether the object t names was read.
func inSnapshot(snap engine.Snapshot, t engine.Target) bool {
	switch t.Kind {
	case engine.KindExternal:
		return true
	case engine.KindService:
		return slices.ContainsFunc(snap.Services, func(s corev1.Service) bool {
			return s.Namespace == t.Namespace && s.Name == t.Name
		})
	case engine.KindPod:
		return slices.ContainsFunc(snap.Pods, func(p corev1.Pod) bool {
			return p.Namespace == t.Namespace && p.Name == t.Name
		})
	case engine.KindDeployment, engine.KindStatefulSet, engine.KindDaemonSet, engine.KindReplicaSet, engine.KindJob:
		return slices.ContainsFunc(snap.Workloads, func(w engine.Workload) bool {
			return w.Kind == t.Kind && w.Namespace == t.Namespace && w.Name == t.Name
		})
	default:
		return false
	}
}
