package engine

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	npav1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"
)

// ErrPolicyNotFound is returned by [ApplyOverlay] when [Overlay.Removed] or
// [Overlay.RemovedCluster] names a policy that is neither in the snapshot nor in the overlay, an
// input error.
var ErrPolicyNotFound = errors.New("policy not found")

// ApplyOverlay returns snap with o applied, for the "after" side of a what-if question. snap is
// not modified.
//
// Objects in o replace the snapshot objects with the same kind, namespace and name, and are added
// otherwise; within o, a later object replaces an earlier one. Objects without a namespace take
// the context namespace, and a policy without one when the context has none is an
// [ErrInvalidQuery] error. An overlay workload resolves to one pod built from its template, with
// origin [OriginAfterRollout] when the snapshot has it and [OriginNotDeployed] when it does not.
// ClusterNetworkPolicies are identified by name alone. Policies named in [Overlay.Removed] and
// [Overlay.RemovedCluster] are left out after the overlay policies are applied, and naming one
// that does not exist is an [ErrPolicyNotFound] error, unless its list could not be read.
func ApplyOverlay(snap Snapshot, o Overlay) (Snapshot, error) {
	out := snap
	ns := snap.Context.Namespace

	// Namespaces are cluster-scoped: the name alone identifies them.
	out.Namespaces = slices.Clone(snap.Namespaces)
	for _, n := range o.Namespaces {
		out.Namespaces = slices.DeleteFunc(out.Namespaces, func(x corev1.Namespace) bool { return x.Name == n.Name })
		out.Namespaces = append(out.Namespaces, n)
	}

	out.Policies = slices.Clone(snap.Policies)
	out.Unsupported = slices.Clone(snap.Unsupported)
	for _, p := range o.Policies {
		p.Namespace = cmp.Or(p.Namespace, ns)
		// An empty namespace marks cluster-scoped entries: a policy left in it would take away the
		// entry of a ClusterNetworkPolicy of the same name.
		if p.Namespace == "" {
			return Snapshot{}, fmt.Errorf("%w: NetworkPolicy %s has no namespace and the context has none",
				ErrInvalidQuery, p.Name)
		}
		out.Policies = slices.DeleteFunc(out.Policies, func(x networkingv1.NetworkPolicy) bool {
			return x.Namespace == p.Namespace && x.Name == p.Name
		})
		out.Policies = append(out.Policies, p)
		// The replaced policy's unsupported fields go with it; the overlay brings its own below.
		out.Unsupported = dropUnsupported(out.Unsupported, p.Namespace, p.Name)
	}
	out.ClusterPolicies = slices.Clone(snap.ClusterPolicies)
	for _, p := range o.ClusterPolicies {
		out.ClusterPolicies = slices.DeleteFunc(out.ClusterPolicies, func(x npav1beta1.ClusterNetworkPolicy) bool {
			return x.Name == p.Name
		})
		out.ClusterPolicies = append(out.ClusterPolicies, p)
		out.Unsupported = dropUnsupported(out.Unsupported, "", p.Name)
	}
	out.Unsupported = append(out.Unsupported, overlayUnsupported(o, ns)...)
	out.Workloads = slices.Clone(snap.Workloads)
	out.Pods = slices.Clone(snap.Pods)
	for _, w := range o.Workloads {
		w.Namespace = cmp.Or(w.Namespace, ns)
		// The origin says whether the template replaces running pods or stands for
		// pods that do not exist yet. Existing means in the cluster: a running pod, or a workload
		// read from it, not one an earlier overlay added.
		target := Target{Kind: w.Kind, Namespace: w.Namespace, Name: w.Name}
		old := findWorkload(snap, target)
		running := slices.ContainsFunc(snap.Pods, func(p corev1.Pod) bool {
			return w.Kind == KindPod && p.Namespace == w.Namespace && p.Name == w.Name
		})
		w.Origin = OriginNotDeployed
		if running || (old != nil && old.Origin != OriginNotDeployed) {
			w.Origin = OriginAfterRollout
		}
		// The rollout replaces the old pods for every target, a Service in front of them included.
		var err error
		if out.Pods, err = dropRolledOut(out.Pods, w, old); err != nil {
			return Snapshot{}, err
		}
		out.Workloads = slices.DeleteFunc(out.Workloads, func(x Workload) bool {
			return x.Kind == w.Kind && x.Namespace == w.Namespace && x.Name == w.Name
		})
		out.Workloads = append(out.Workloads, w)
	}

	out.Services = slices.Clone(snap.Services)
	for _, svc := range o.Services {
		svc.Namespace = cmp.Or(svc.Namespace, ns)
		out.Services = slices.DeleteFunc(out.Services, func(x corev1.Service) bool {
			return x.Namespace == svc.Namespace && x.Name == svc.Name
		})
		out.Services = append(out.Services, svc)
	}

	out, err := removePolicies(out, snap, o.Removed)
	if err != nil {
		return Snapshot{}, err
	}

	return removeClusterPolicies(out, snap, o.RemovedCluster)
}

// overlayUnsupported returns the overlay's Unsupported entries, a NetworkPolicy's without
// namespace in the context namespace ns.
func overlayUnsupported(o Overlay, ns string) []UnsupportedPolicy {
	var entries []UnsupportedPolicy
	for _, u := range o.Unsupported {
		// An empty namespace marks a ClusterNetworkPolicy's entry, and also a NetworkPolicy's
		// without namespace. When both kinds have that name, the entry counts for both: a policy
		// wrongly reported as unsupported gives an undetermined answer, never a wrong one.
		cluster := u.Namespace == "" && slices.ContainsFunc(o.ClusterPolicies,
			func(p npav1beta1.ClusterNetworkPolicy) bool { return p.Name == u.Name })
		policy := u.Namespace != "" || !cluster || slices.ContainsFunc(o.Policies,
			func(p networkingv1.NetworkPolicy) bool { return p.Namespace == "" && p.Name == u.Name })
		if cluster {
			entries = append(entries, u)
		}
		if policy {
			u.Namespace = cmp.Or(u.Namespace, ns)
			entries = append(entries, u)
		}
	}

	return entries
}

// removeClusterPolicies leaves out the ClusterNetworkPolicies named in removed.
func removeClusterPolicies(out, snap Snapshot, removed []string) (Snapshot, error) {
	for i, name := range removed {
		if name == "" || strings.Contains(name, "/") {
			return Snapshot{}, fmt.Errorf("%w: removed ClusterNetworkPolicy %q is not a name", ErrInvalidQuery, name)
		}
		kept := slices.DeleteFunc(slices.Clone(out.ClusterPolicies), func(p npav1beta1.ClusterNetworkPolicy) bool {
			return p.Name == name
		})
		// A repeat was removed already, and without the list there is no way to tell whether the
		// policy exists; neither is an error.
		unknown := slices.Contains(removed[:i], name) || snap.hasGap("", kindClusterNetworkPolicy)
		if len(kept) == len(out.ClusterPolicies) && !unknown {
			return Snapshot{}, fmt.Errorf("%w: ClusterNetworkPolicy %s", ErrPolicyNotFound, name)
		}
		out.ClusterPolicies = kept
		out.Unsupported = dropUnsupported(out.Unsupported, "", name)
	}

	return out, nil
}

// removePolicies leaves out the policies named in removed, as "namespace/name".
func removePolicies(out, snap Snapshot, removed []string) (Snapshot, error) {
	for i, ref := range removed {
		namespace, name, ok := strings.Cut(ref, "/")
		if !ok || namespace == "" || name == "" {
			return Snapshot{}, fmt.Errorf("%w: removed policy %q is not namespace/name", ErrInvalidQuery, ref)
		}
		kept := slices.DeleteFunc(slices.Clone(out.Policies), func(p networkingv1.NetworkPolicy) bool {
			return p.Namespace == namespace && p.Name == name
		})
		// A repeat was removed already, and without the namespace's policies there is no way to
		// tell whether the policy exists; neither is an error.
		unknown := slices.Contains(removed[:i], ref) || snap.hasGap(namespace, kindNetworkPolicy)
		if len(kept) == len(out.Policies) && !unknown {
			return Snapshot{}, fmt.Errorf("%w: %s", ErrPolicyNotFound, ref)
		}
		out.Policies = kept
		out.Unsupported = dropUnsupported(out.Unsupported, namespace, name)
	}

	return out, nil
}

// dropRolledOut removes the pods an overlay workload replaces: the pod itself for a Pod, the
// pods its cluster selector matches for a controller that existed.
func dropRolledOut(pods []corev1.Pod, w Workload, old *Workload) ([]corev1.Pod, error) {
	var sel *metav1.LabelSelector
	switch {
	case w.Kind == KindPod:
	case old != nil && old.Selector != nil:
		sel = old.Selector
	default:
		return pods, nil
	}
	var err error
	pods = slices.DeleteFunc(pods, func(p corev1.Pod) bool {
		if p.Namespace != w.Namespace {
			return false
		}
		if sel == nil {
			return p.Name == w.Name
		}
		matched, matchErr := selectorMatches(sel, p.Labels)
		err = cmp.Or(err, matchErr)

		return matched
	})
	if err != nil {
		return nil, fmt.Errorf("%w: selector of %s %s/%s: %w", ErrInvalidQuery, w.Kind, w.Namespace, w.Name, err)
	}

	return pods, nil
}

func dropUnsupported(list []UnsupportedPolicy, namespace, name string) []UnsupportedPolicy {
	return slices.DeleteFunc(list, func(u UnsupportedPolicy) bool { return u.Namespace == namespace && u.Name == name })
}

// Compare pairs the verdicts of one query asked before and after an overlay. The caller evaluates
// the query twice, on the snapshot and on the result of [ApplyOverlay], so both verdicts come
// from the same engine. Changed lists, in order, the pairs whose result or allowed ports differ,
// and the pairs present in only one of the two verdicts, as happens when a rollout regroups the
// pods.
func Compare(before, after Verdict) Comparison {
	pairs := map[PairKey][2]*PairVerdict{}
	for i := range before.Pairs {
		p := &before.Pairs[i]
		key := PairKey{Source: p.Source, Destination: p.Destination}
		pairs[key] = [2]*PairVerdict{p, nil}
	}
	for i := range after.Pairs {
		p := &after.Pairs[i]
		key := PairKey{Source: p.Source, Destination: p.Destination}
		both := pairs[key]
		both[1] = p
		pairs[key] = both
	}

	var changed []PairKey
	for key, both := range pairs {
		b, a := both[0], both[1]
		if b == nil || a == nil || b.Result != a.Result || !b.Ports.Equal(a.Ports) {
			changed = append(changed, key)
		}
	}
	slices.SortFunc(changed, func(x, y PairKey) int {
		return cmp.Or(cmp.Compare(x.Source, y.Source), cmp.Compare(x.Destination, y.Destination))
	})

	return Comparison{Before: before, After: after, Changed: changed}
}
