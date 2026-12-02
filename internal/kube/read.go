// Package kube reads the cluster through kubectl and turns what it prints into an engine
// snapshot. It is the only package of varco that runs a process.
package kube

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"sync"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	sigsjson "sigs.k8s.io/json"
	npav1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"github.com/CDimonaco/varco/pkg/engine"
)

// ErrKubectl wraps every kubectl failure other than a forbidden read or a missing object.
var ErrKubectl = errors.New("kubectl failed")

// Runner runs kubectl with args and returns what it printed. err is non-nil when kubectl could
// not be started or exited with a non-zero status.
type Runner func(ctx context.Context, args []string) (stdout, stderr []byte, err error)

// ExecRunner returns a Runner that executes the kubectl binary at path (looked up in PATH when
// it is a bare name). kubectl reads its own environment, KUBECONFIG included.
func ExecRunner(path string) Runner {
	return func(ctx context.Context, args []string) ([]byte, []byte, error) {
		var stdout, stderr bytes.Buffer
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()

		return stdout.Bytes(), stderr.Bytes(), err
	}
}

// CurrentContext reads the context kubectl would use with flags: its name, its cluster and its
// namespace, "default" when the context sets none. A --cluster or --server flag overrides the
// cluster kubectl talks to, so it also overrides the cluster shown.
//
// Without a kubeconfig context, as with only --server and --token, or inside a pod where kubectl
// uses the service account, there is nothing to read: the context is reported as "(none)" and the
// namespace as "default", and kubectl still connects on its own.
func CurrentContext(ctx context.Context, run Runner, flags []string) (engine.Context, error) {
	out, err := kubectl(ctx, run, flags, "config", "view", "--minify", "-o", outputJSON)
	if errors.Is(err, errNoContext) {
		return engine.Context{Name: "(none)", Cluster: cmpOr(flagValue(flags, "cluster"), flagValue(flags, "server"),
			"in-cluster"), Namespace: "default"}, nil
	}
	if err != nil {
		return engine.Context{}, err
	}
	var config struct {
		Current  string `json:"current-context"`
		Contexts []struct {
			Name    string `json:"name"`
			Context struct {
				Cluster   string `json:"cluster"`
				Namespace string `json:"namespace"`
			} `json:"context"`
		} `json:"contexts"`
	}
	if err = json.Unmarshal(out, &config); err != nil {
		return engine.Context{}, fmt.Errorf("%w: decode kubectl config: %w", ErrKubectl, err)
	}

	kctx := engine.Context{Name: config.Current, Namespace: "default"}
	for _, c := range config.Contexts {
		if c.Name == config.Current {
			kctx.Cluster = c.Context.Cluster
			if c.Context.Namespace != "" {
				kctx.Namespace = c.Context.Namespace
			}
		}
	}
	kctx.Cluster = cmpOr(flagValue(flags, "cluster"), flagValue(flags, "server"), kctx.Cluster)

	return kctx, nil
}

// flagValue returns the value of --name=value in flags, or "".
func flagValue(flags []string, name string) string {
	for _, f := range flags {
		if v, ok := strings.CutPrefix(f, "--"+name+"="); ok {
			return v
		}
	}

	return ""
}

func cmpOr(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}

	return ""
}

// verbGet is the only kubectl verb varco uses on the cluster, always with JSON output.
const (
	verbGet    = "get"
	outputJSON = "json"
)

// errForbidden, errNotFound, errNotServed and errNoContext classify kubectl failures varco can
// carry on with.
var (
	errForbidden = errors.New("forbidden")
	errNotFound  = errors.New("not found")
	errNotServed = errors.New("resource type not served")
	// errUnreadableVersion marks an API that is installed in none of the versions varco reads.
	errUnreadableVersion = errors.New("served in a version varco cannot read")
	errNoContext         = errors.New("no kubeconfig context")
)

// ErrInvalidName is returned for a namespace or object name that is not a valid Kubernetes name.
var ErrInvalidName = errors.New("invalid name")

// kubectl runs one command with the connection flags in front and classifies its failure:
// a forbidden read and a missing object are reported apart, everything else is ErrKubectl.
func kubectl(ctx context.Context, run Runner, flags []string, args ...string) ([]byte, error) {
	stdout, stderr, err := run(ctx, slices.Concat(flags, args))
	if err == nil {
		return stdout, nil
	}
	message := strings.TrimSpace(string(stderr))
	switch {
	case strings.Contains(message, "(Forbidden)"):
		return nil, fmt.Errorf("%w: %s", errForbidden, message)
	case strings.Contains(message, "(NotFound)"):
		return nil, fmt.Errorf("%w: %s", errNotFound, message)
	case strings.Contains(message, "the server doesn't have a resource type"):
		return nil, fmt.Errorf("%w: %s", errNotServed, message)
	case strings.Contains(message, "current-context must exist"):
		return nil, fmt.Errorf("%w: %s", errNoContext, message)
	case message == "":
		return nil, fmt.Errorf("%w: kubectl %s: %w", ErrKubectl, strings.Join(args, " "), err)
	default:
		return nil, fmt.Errorf("%w: kubectl %s: %s", ErrKubectl, strings.Join(args, " "), message)
	}
}

// read is one kubectl read and where its result goes in the snapshot.
type read struct {
	args []string
	// object is true for the read of one named object, which may not exist. A list never answers
	// NotFound for a missing namespace (it is empty); a NotFound on a list means the API itself is
	// not served, which must fail rather than look like an empty, open namespace.
	object bool
	// optional is true for the read of an API that may not be installed: a resource type the
	// server does not serve then reads as nothing. A NotFound on its list is settled by the API
	// server's discovery (settleNotFound).
	optional bool
	// fallback is read instead when the server does not serve the resource type of args.
	fallback []string
	// probe is read when neither args nor fallback is served. If it is served, the API is installed
	// in a version varco cannot read, and the read counts as a gap: treating it as not installed
	// would drop every policy of that resource without notice.
	probe []string
	// gap is recorded when the read is forbidden.
	gap engine.Gap
	// store decodes the output into the snapshot.
	store func(snap *engine.Snapshot, out []byte) error
}

// run runs the read, then its fallback and its probe when the server does not serve the resource
// type.
func (r read) run(ctx context.Context, run Runner, flags []string) ([]byte, error) {
	// staleList is a NotFound on the list of an optional API: maybe not served, see settleNotFound.
	staleList := func(err error) bool { return r.optional && !r.object && errors.Is(err, errNotFound) }
	out, err := kubectl(ctx, run, flags, r.args...)
	if (errors.Is(err, errNotServed) || staleList(err)) && r.fallback != nil {
		out, err = kubectl(ctx, run, flags, r.fallback...)
	}
	if staleList(err) {
		return nil, r.settleNotFound(ctx, run, flags, err)
	}
	if !errors.Is(err, errNotServed) || r.probe == nil {
		return out, err
	}
	switch _, probeErr := kubectl(ctx, run, flags, r.probe...); {
	case errors.Is(probeErr, errNotServed):
		return nil, err
	case probeErr != nil:
		return nil, probeErr
	default:
		return nil, errUnreadableVersion
	}
}

// settleNotFound decides what a NotFound on the list of an optional API means. kubectl resolves
// the resource through its discovery cache, which can still name a resource whose CRD was removed
// or no longer serves that version; the API server then answers NotFound for the collection. A
// raw request is not cached, so the API server's own discovery settles it: the resource is not
// installed when no served version of its group lists it, installed in a version varco cannot
// read when only other versions list it, and a failure (notFound) when a version varco reads
// lists it, which no silent answer can explain.
func (r read) settleNotFound(ctx context.Context, run Runner, flags []string, notFound error) error {
	// Every read of an optional API names its resource as resource.version.group.
	resource, qualified, _ := strings.Cut(r.args[1], ".")
	version, group, _ := strings.Cut(qualified, ".")
	readable := []string{version}
	if r.fallback != nil {
		_, qualified, _ = strings.Cut(r.fallback[1], ".")
		fallbackVersion, _, _ := strings.Cut(qualified, ".")
		readable = append(readable, fallbackVersion)
	}
	out, err := kubectl(ctx, run, flags, verbGet, "--raw", "/apis/"+group)
	if errors.Is(err, errNotFound) {
		return errNotServed
	}
	var apiGroup metav1.APIGroup
	if err == nil {
		err = json.Unmarshal(out, &apiGroup)
	}
	if err != nil {
		return fmt.Errorf("%w: discovery of %s: %w", ErrKubectl, group, err)
	}
	unreadable := false
	for _, v := range apiGroup.Versions {
		versionOut, versionErr := kubectl(ctx, run, flags, verbGet, "--raw", "/apis/"+v.GroupVersion)
		var list metav1.APIResourceList
		if versionErr == nil {
			versionErr = json.Unmarshal(versionOut, &list)
		}
		if versionErr != nil {
			return fmt.Errorf("%w: discovery of %s: %w", ErrKubectl, v.GroupVersion, versionErr)
		}
		if !slices.ContainsFunc(list.APIResources, func(a metav1.APIResource) bool { return a.Name == resource }) {
			continue
		}
		if slices.Contains(readable, v.Version) {
			return notFound
		}
		unreadable = true
	}
	if unreadable {
		return errUnreadableVersion
	}

	return errNotServed
}

// Read builds the snapshot for a query between targets: the Namespace objects, pods and
// NetworkPolicies of the targets' namespaces, the target objects themselves, and the cluster-scoped
// policies of the Network Policy API when it is installed. Nothing else is read. Reads run in
// parallel; a forbidden read becomes a Gap and a missing target object is left out for the engine
// to report.
func Read(
	ctx context.Context, run Runner, flags []string, kctx engine.Context, targets ...engine.Target,
) (engine.Snapshot, error) {
	if err := checkNames(targets); err != nil {
		return engine.Snapshot{}, err
	}
	reads := readsFor(targets)
	outputs := make([][]byte, len(reads))
	errs := make([]error, len(reads))
	var wg sync.WaitGroup
	for i, r := range reads {
		wg.Go(func() { outputs[i], errs[i] = r.run(ctx, run, flags) })
	}
	wg.Wait()

	// Results are stored in the order of reads, not of completion, so the snapshot is the same on
	// every run.
	snap := engine.Snapshot{Context: kctx}
	for i, r := range reads {
		switch {
		case errors.Is(errs[i], errForbidden), errors.Is(errs[i], errUnreadableVersion):
			snap.Gaps = append(snap.Gaps, r.gap)
		case errors.Is(errs[i], errNotFound) && r.object:
		case errors.Is(errs[i], errNotServed) && r.optional:
		case errors.Is(errs[i], errNotServed):
			return engine.Snapshot{}, fmt.Errorf("%w: %w", ErrKubectl, errs[i])
		case errors.Is(errs[i], errNotFound):
			return engine.Snapshot{}, fmt.Errorf("%w: %w", ErrKubectl, errs[i])
		case errs[i] != nil:
			return engine.Snapshot{}, errs[i]
		default:
			if err := r.store(&snap, outputs[i]); err != nil {
				return engine.Snapshot{}, fmt.Errorf(
					"%w: decode kubectl %s: %w",
					ErrKubectl,
					strings.Join(r.args, " "),
					err,
				)
			}
		}
	}

	return snap, nil
}

// readsFor lists the reads a query needs: per namespace its object, pods and policies, then one
// read per named workload or Service. Pod targets are found in the pod list.
func readsFor(targets []engine.Target) []read {
	var namespaces []string
	for _, t := range targets {
		if t.Kind != engine.KindExternal && !slices.Contains(namespaces, t.Namespace) {
			namespaces = append(namespaces, t.Namespace)
		}
	}

	var reads []read
	for _, ns := range namespaces {
		reads = append(reads,
			read{
				args:   []string{verbGet, "namespaces", ns, "-o", outputJSON},
				object: true,
				gap:    engine.Gap{Kind: "Namespace", Name: ns},
				store: func(snap *engine.Snapshot, out []byte) error {
					var n corev1.Namespace
					err := json.Unmarshal(out, &n)
					snap.Namespaces = append(snap.Namespaces, n)

					return err
				},
			},
			read{
				args:  []string{verbGet, "pods", "-n", ns, "-o", outputJSON},
				gap:   engine.Gap{Namespace: ns, Kind: "Pod"},
				store: func(snap *engine.Snapshot, out []byte) error { return decodeList(out, &snap.Pods) },
			},
			read{
				args:  []string{verbGet, "networkpolicies", "-n", ns, "-o", outputJSON},
				gap:   engine.Gap{Namespace: ns, Kind: "NetworkPolicy"},
				store: storePolicies,
			},
		)
	}

	if len(namespaces) > 0 {
		reads = append(reads, clusterReads()...)
	}

	for _, t := range targets {
		resource, ok := resourceOf(t.Kind)
		if !ok {
			continue
		}
		reads = append(reads, read{
			args:   []string{verbGet, resource, t.Name, "-n", t.Namespace, "-o", outputJSON},
			object: true,
			gap:    engine.Gap{Namespace: t.Namespace, Kind: string(t.Kind), Name: t.Name},
			store: func(snap *engine.Snapshot, out []byte) error {
				if t.Kind == engine.KindService {
					var svc corev1.Service
					err := json.Unmarshal(out, &svc)
					snap.Services = append(snap.Services, svc)

					return err
				}
				w, err := decodeWorkload(out, t.Kind)
				snap.Workloads = append(snap.Workloads, w)

				return err
			},
		})
	}

	return reads
}

// The resources of the Network Policy API, version-qualified so kubectl reads exactly that version.
// ClusterNetworkPolicy is read as v1beta1, or as v1alpha2 on clusters that serve only that version:
// both versions have the same schema. The earlier AdminNetworkPolicy and BaselineAdminNetworkPolicy
// are read only to report that they exist.
const (
	resourceCNPv1beta1  = "clusternetworkpolicies.v1beta1.policy.networking.k8s.io"
	resourceCNPv1alpha2 = "clusternetworkpolicies.v1alpha2.policy.networking.k8s.io"
	resourceCNPAny      = "clusternetworkpolicies.policy.networking.k8s.io"
	resourceANP         = "adminnetworkpolicies.v1alpha1.policy.networking.k8s.io"
	resourceBANP        = "baselineadminnetworkpolicies.v1alpha1.policy.networking.k8s.io"
)

// clusterReads lists the reads of the cluster-scoped policies. They are the only reads outside
// the targets' namespaces, because these policies have no namespace. A cluster without the
// API serves none of them, and the snapshot is then the same as without these reads.
func clusterReads() []read {
	legacy := func(kind string) func(snap *engine.Snapshot, out []byte) error {
		return func(snap *engine.Snapshot, out []byte) error {
			var objects []metav1.PartialObjectMetadata
			if err := decodeList(out, &objects); err != nil {
				return err
			}
			for _, o := range objects {
				snap.LegacyAdminPolicies = append(snap.LegacyAdminPolicies, kind+"/"+o.Name)
			}

			return nil
		}
	}

	return []read{
		{
			args:     []string{verbGet, resourceCNPv1beta1, "-o", outputJSON},
			fallback: []string{verbGet, resourceCNPv1alpha2, "-o", outputJSON},
			probe:    []string{verbGet, resourceCNPAny, "-o", outputJSON},
			optional: true,
			gap:      engine.Gap{Kind: "ClusterNetworkPolicy"},
			store:    storeClusterPolicies,
		},
		{
			args: []string{verbGet, resourceANP, "-o", outputJSON}, optional: true,
			gap: engine.Gap{Kind: "AdminNetworkPolicy"}, store: legacy("AdminNetworkPolicy"),
		},
		{
			args: []string{verbGet, resourceBANP, "-o", outputJSON}, optional: true,
			gap: engine.Gap{Kind: "BaselineAdminNetworkPolicy"}, store: legacy("BaselineAdminNetworkPolicy"),
		},
	}
}

// checkNames rejects namespaces and names that are not valid Kubernetes names (DNS-1123). They
// become kubectl arguments, and a value such as "-A" or "--server=https://example" would be read
// by kubectl as a flag: listing every namespace, or sending the user's credentials elsewhere.
// Valid names never start with "-", so validation closes that path.
func checkNames(targets []engine.Target) error {
	for _, t := range targets {
		if t.Kind == engine.KindExternal {
			continue
		}
		if errs := validation.IsDNS1123Label(t.Namespace); len(errs) > 0 {
			return fmt.Errorf("%w: namespace %q: %s", ErrInvalidName, t.Namespace, errs[0])
		}
		if errs := validation.IsDNS1123Subdomain(t.Name); len(errs) > 0 {
			return fmt.Errorf("%w: name %q: %s", ErrInvalidName, t.Name, errs[0])
		}
	}

	return nil
}

// resourceOf returns the kubectl resource read for a target kind. Pods are found in the pod
// list and external targets have no object, so neither is read on its own.
func resourceOf(kind engine.TargetKind) (string, bool) {
	switch kind {
	case engine.KindDeployment:
		return "deployments", true
	case engine.KindStatefulSet:
		return "statefulsets", true
	case engine.KindDaemonSet:
		return "daemonsets", true
	case engine.KindReplicaSet:
		return "replicasets", true
	case engine.KindJob:
		return "jobs", true
	case engine.KindService:
		return "services", true
	case engine.KindPod, engine.KindExternal:
		return "", false
	default:
		return "", false
	}
}

// decodeWorkload reads the selector and pod template every pod controller kind has in the same
// place (spec.selector, spec.template).
func decodeWorkload(out []byte, kind engine.TargetKind) (engine.Workload, error) {
	var obj struct {
		Metadata metav1.ObjectMeta `json:"metadata"`
		Spec     struct {
			Selector *metav1.LabelSelector  `json:"selector"`
			Template corev1.PodTemplateSpec `json:"template"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(out, &obj); err != nil {
		return engine.Workload{}, err
	}

	return engine.Workload{
		Kind: kind, Namespace: obj.Metadata.Namespace, Name: obj.Metadata.Name,
		Selector: obj.Spec.Selector, Template: obj.Spec.Template,
	}, nil
}

func decodeList[T any](out []byte, into *[]T) error {
	var list struct {
		Items []T `json:"items"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return err
	}
	*into = append(*into, list.Items...)

	return nil
}

// storePolicies decodes NetworkPolicies strictly. A plain decode into the networking/v1 structs
// would drop a field added by a newer Kubernetes release, and the verdict would then be wrong
// without notice (spec edge cases); such a policy is kept, so it still isolates, and listed in
// Unsupported with the path of the first unknown field.
func storePolicies(snap *engine.Snapshot, out []byte) error {
	var list struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return err
	}
	for _, raw := range list.Items {
		var p networkingv1.NetworkPolicy
		strict, err := sigsjson.UnmarshalStrict(raw, &p)
		if err != nil {
			return err
		}
		snap.Policies = append(snap.Policies, p)
		if len(strict) > 0 {
			snap.Unsupported = append(snap.Unsupported, engine.UnsupportedPolicy{
				Namespace: p.Namespace, Name: p.Name, Field: unknownField(strict[0]),
			})
		}
	}

	return nil
}

// storeClusterPolicies decodes ClusterNetworkPolicies strictly, as storePolicies does for
// NetworkPolicies. A ClusterNetworkPolicy has no namespace, and its Unsupported entry has none
// either.
func storeClusterPolicies(snap *engine.Snapshot, out []byte) error {
	var list struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return err
	}
	for _, raw := range list.Items {
		var p npav1beta1.ClusterNetworkPolicy
		strict, err := sigsjson.UnmarshalStrict(raw, &p)
		if err != nil {
			return err
		}
		snap.ClusterPolicies = append(snap.ClusterPolicies, p)
		if len(strict) > 0 {
			snap.Unsupported = append(snap.Unsupported, engine.UnsupportedPolicy{
				Name: p.Name, Field: unknownField(strict[0]),
			})
		}
	}

	return nil
}

// unknownField extracts the field path from a strict decoding error such as
// `unknown field "spec.ingress[0].from[0].newPeer"`.
func unknownField(err error) string {
	msg := err.Error()
	if start, end := strings.Index(msg, `"`), strings.LastIndex(msg, `"`); start >= 0 && end > start {
		return msg[start+1 : end]
	}

	return msg
}
