package cli

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/CDimonaco/varco/pkg/engine"
)

// errorCode is one of the fixed codes of the JSON error document.
type errorCode string

// The error codes used by can-reach. InvalidManifest and PolicyNotFound come with -f,
// --without-policy and --without-cluster-policy.
const (
	codeUsage           errorCode = "UsageError"
	codeTargetNotFound  errorCode = "TargetNotFound"
	codeUnsupportedKind errorCode = "UnsupportedKind"
	codeInvalidManifest errorCode = "InvalidManifest"
	codePolicyNotFound  errorCode = "PolicyNotFound"
	codeKubectlFailed   errorCode = "KubectlFailed"
)

// cliError is every failure that exits with 2.
type cliError struct {
	code    errorCode
	message string
	// target is the argument the error is about, when there is one.
	target string
	// stderrOnly skips the JSON error document, for when stdout itself failed.
	stderrOnly bool
}

func (e *cliError) Error() string { return e.message }

// kinds maps the accepted kind names, kubectl short names included, to target kinds.
func kinds() map[string]engine.TargetKind {
	return map[string]engine.TargetKind{
		"po": engine.KindPod, "pod": engine.KindPod, "pods": engine.KindPod,
		"deploy": engine.KindDeployment, "deployment": engine.KindDeployment, "deployments": engine.KindDeployment,
		"sts": engine.KindStatefulSet, "statefulset": engine.KindStatefulSet, "statefulsets": engine.KindStatefulSet,
		"ds": engine.KindDaemonSet, "daemonset": engine.KindDaemonSet, "daemonsets": engine.KindDaemonSet,
		"rs": engine.KindReplicaSet, "replicaset": engine.KindReplicaSet, "replicasets": engine.KindReplicaSet,
		"job": engine.KindJob, "jobs": engine.KindJob,
		"svc": engine.KindService, "service": engine.KindService, "services": engine.KindService,
	}
}

// parseTarget parses KIND/NAME or ip/ADDRESS[/PREFIX] (docs/cli.md). The namespace is set
// later, once the context namespace is known.
func parseTarget(arg string) (engine.Target, error) {
	kind, name, ok := strings.Cut(arg, "/")
	if !ok || kind == "" || name == "" {
		return engine.Target{}, &cliError{code: codeUsage, target: arg,
			message: fmt.Sprintf("target %q is not KIND/NAME or ip/ADDRESS", arg)}
	}

	if strings.EqualFold(kind, "ip") {
		prefix, err := parseAddress(name)
		if err != nil {
			return engine.Target{}, &cliError{code: codeUsage, target: arg,
				message: fmt.Sprintf("target %q: %q is not an IP address or CIDR", arg, name)}
		}

		return engine.Target{Kind: engine.KindExternal, CIDR: prefix}, nil
	}

	targetKind, ok := kinds()[strings.ToLower(kind)]
	if !ok {
		return engine.Target{}, &cliError{code: codeUnsupportedKind, target: arg,
			message: fmt.Sprintf("target %q: kind %q is not supported", arg, kind)}
	}
	// Names become kubectl arguments; a valid Kubernetes name never starts with "-", so this also
	// keeps a name from being read by kubectl as a flag.
	if errs := validation.IsDNS1123Subdomain(name); len(errs) > 0 {
		return engine.Target{}, &cliError{code: codeUsage, target: arg,
			message: fmt.Sprintf("target %q: %q is not a valid name: %s", arg, name, errs[0])}
	}

	return engine.Target{Kind: targetKind, Name: name}, nil
}

// checkNamespace rejects a namespace that is not a valid Kubernetes namespace name, for the
// same reason parseTarget validates names.
func checkNamespace(t engine.Target) error {
	if t.Kind == engine.KindExternal {
		return nil
	}
	if errs := validation.IsDNS1123Label(t.Namespace); len(errs) > 0 {
		return &cliError{code: codeUsage, message: fmt.Sprintf("namespace %q is not valid: %s", t.Namespace, errs[0])}
	}

	return nil
}

// checkRemoved validates --without-policy values before any kubectl call: NAMESPACE/NAME with
// valid Kubernetes names.
func checkRemoved(refs []string) error {
	for _, ref := range refs {
		ns, name, ok := strings.Cut(ref, "/")
		if !ok || len(validation.IsDNS1123Label(ns)) > 0 || len(validation.IsDNS1123Subdomain(name)) > 0 {
			return &cliError{
				code:    codeUsage,
				message: fmt.Sprintf("--without-policy %q: expected NAMESPACE/NAME with valid Kubernetes names", ref),
			}
		}
	}

	return nil
}

// checkRemovedCluster validates --without-cluster-policy values before any kubectl call: NAME,
// a valid Kubernetes name. A ClusterNetworkPolicy is cluster-scoped, so the value carries no
// namespace.
func checkRemovedCluster(names []string) error {
	for _, name := range names {
		if len(validation.IsDNS1123Subdomain(name)) > 0 {
			return &cliError{
				code:    codeUsage,
				message: fmt.Sprintf("--without-cluster-policy %q: expected NAME, a valid Kubernetes name", name),
			}
		}
	}

	return nil
}

// checkRemovedNamespaces rejects --without-policy values outside the query's namespaces. Docs: a
// policy selects pods of its own namespace only, so removing one elsewhere cannot change the
// answer, and varco does not read that namespace to check that the policy exists.
func checkRemovedNamespaces(refs []string, src, dst engine.Target) error {
	for _, ref := range refs {
		if ns, _, _ := strings.Cut(ref, "/"); ns != src.Namespace && ns != dst.Namespace {
			return &cliError{code: codeUsage, message: fmt.Sprintf(
				"--without-policy %s: a policy only selects pods in its own namespace, and %s is neither the source "+
					"nor the destination namespace", ref, ns)}
		}
	}

	return nil
}

// parseAddress accepts a CIDR or a single address, which becomes a /32 or /128 prefix.
func parseAddress(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}

	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// checkQuery rejects questions that have no answer before any cluster read.
func checkQuery(src, dst engine.Target, port *engine.Port) error {
	switch {
	case src.Kind == engine.KindService:
		return &cliError{
			code:    codeUsage,
			message: "a Service can only be a destination: name its pods' workload as source",
		}
	case src.Kind == engine.KindExternal && dst.Kind == engine.KindExternal:
		return &cliError{code: codeUsage, message: "source and destination cannot both be ip/ addresses"}
	// Spec, edge cases: there is no Service port to translate to a pod port.
	case port == nil && dst.Kind == engine.KindService:
		return &cliError{
			code:    codeUsage,
			message: "a Service destination needs --port, a port of the Service; name its pods' workload to list ports",
		}
	default:
		return nil
	}
}

// parsePort parses PORT[/PROTOCOL]. The protocol defaults to TCP and is accepted
// in any case.
func parsePort(s string) (*engine.Port, error) {
	number, protocol, hasProtocol := strings.Cut(s, "/")
	n, err := strconv.ParseInt(number, 10, 32)
	if err != nil || n < 1 || n > 65535 {
		return nil, &cliError{
			code:    codeUsage,
			message: fmt.Sprintf("--port %q: the port must be a number from 1 to 65535", s),
		}
	}
	port := &engine.Port{Number: int32(n), Protocol: corev1.ProtocolTCP}
	if hasProtocol {
		port.Protocol = corev1.Protocol(strings.ToUpper(protocol))
		switch port.Protocol {
		case corev1.ProtocolTCP, corev1.ProtocolUDP, corev1.ProtocolSCTP:
		default:
			return nil, &cliError{
				code:    codeUsage,
				message: fmt.Sprintf("--port %q: the protocol must be TCP, UDP or SCTP", s),
			}
		}
	}

	return port, nil
}

// describeTarget renders a target as in the text output: namespace/kind/name or ip/CIDR.
func describeTarget(t engine.Target) string {
	if t.Kind == engine.KindExternal {
		return "ip/" + addressString(t.CIDR)
	}

	return t.Namespace + "/" + strings.ToLower(string(t.Kind)) + "/" + t.Name
}

// addressString shows a single address without its /32 or /128, as it was typed.
func addressString(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}

	return p.String()
}
