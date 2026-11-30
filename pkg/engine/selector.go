package engine

import (
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	npav1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"
)

// selectorMatches reports whether sel selects an object carrying lbls, using the API server's own
// selector implementation so matchLabels and matchExpressions behave exactly as upstream.
//
// A nil sel matches nothing, as in metav1.LabelSelectorAsSelector. NetworkPolicy gives an absent
// selector a different meaning per field (a peer without namespaceSelector means "the policy's
// namespace", not "no namespace"), so callers decide what nil means before calling this. An empty
// selector matches everything, including objects without labels.
func selectorMatches(sel *metav1.LabelSelector, lbls map[string]string) (bool, error) {
	selector, err := metav1.LabelSelectorAsSelector(sel)
	if err != nil {
		return false, fmt.Errorf("invalid label selector: %w", err)
	}

	return selector.Matches(labels.Set(lbls)), nil
}

// selectorCache keeps the selectors compiled during one Evaluate call. Compiling validates every
// key and value with regular expressions, and the same few selectors are matched against every
// pod group pair, so compiling once per selector instead of once per match is most of the cost
// of a large question. It lives in the snapshot copy Evaluate works on, never in a
// global. Entries are keyed by address: the selectors live in the snapshot, whose addresses do not
// change during the call.
type selectorCache struct {
	compiled map[*metav1.LabelSelector]compiledSelector
	// rules holds each policy's rules per direction, with their field paths and fixed port sets.
	rules map[ruleKey][]rule
	// namespaces holds the labels namespace selectors see, per namespace of the snapshot.
	namespaces map[string]map[string]string
	// refs holds "namespace/name" per index of Snapshot.Policies.
	refs []string
}

// ruleKey identifies the rules of the policy at an index of Snapshot.Policies for a direction.
type ruleKey struct {
	policy int
	dir    Direction
}

type compiledSelector struct {
	selector labels.Selector
	err      error
}

// compileSelectors prepares, before the evaluation starts, what every pod group pair would
// otherwise compute again: the compiled selectors of the snapshot's policies and workloads, the
// rules of each policy and the namespace labels. The cache is only read afterwards and can be
// shared by the goroutines of evaluatePairs.
func compileSelectors(snap Snapshot) *selectorCache {
	c := &selectorCache{
		compiled:   map[*metav1.LabelSelector]compiledSelector{},
		rules:      map[ruleKey][]rule{},
		namespaces: map[string]map[string]string{},
	}
	for _, ns := range snap.Namespaces {
		c.namespaces[ns.Name], _ = snap.namespaceLabels(ns.Name)
	}
	add := func(sel *metav1.LabelSelector) {
		if sel != nil {
			selector, err := metav1.LabelSelectorAsSelector(sel)
			c.compiled[sel] = compiledSelector{selector: selector, err: err}
		}
	}
	for i := range snap.Policies {
		c.refs = append(c.refs, snap.Policies[i].Namespace+"/"+snap.Policies[i].Name)
		for _, dir := range []Direction{DirectionIngress, DirectionEgress} {
			c.rules[ruleKey{policy: i, dir: dir}] = withFixedPorts(rulesOf(snap.Policies[i], dir))
		}
		spec := &snap.Policies[i].Spec
		add(&spec.PodSelector)
		for _, r := range spec.Ingress {
			for _, peer := range r.From {
				add(peer.PodSelector)
				add(peer.NamespaceSelector)
			}
		}
		for _, r := range spec.Egress {
			for _, peer := range r.To {
				add(peer.PodSelector)
				add(peer.NamespaceSelector)
			}
		}
	}
	for i := range snap.Workloads {
		add(snap.Workloads[i].Selector)
	}
	for i := range snap.ClusterPolicies {
		for _, sel := range clusterSelectors(&snap.ClusterPolicies[i].Spec) {
			add(sel)
		}
	}

	return c
}

// clusterSelectors returns the label selectors of a ClusterNetworkPolicy spec, nil ones included,
// as pointers into the spec.
func clusterSelectors(spec *npav1beta1.ClusterNetworkPolicySpec) []*metav1.LabelSelector {
	sels := []*metav1.LabelSelector{spec.Subject.Namespaces}
	addPods := func(np *npav1beta1.NamespacedPod) {
		if np != nil {
			sels = append(sels, &np.NamespaceSelector, &np.PodSelector)
		}
	}
	addPods(spec.Subject.Pods)
	for _, r := range spec.Ingress {
		for _, peer := range r.From {
			sels = append(sels, peer.Namespaces)
			addPods(peer.Pods)
		}
	}
	for _, r := range spec.Egress {
		for _, peer := range r.To {
			sels = append(sels, peer.Namespaces)
			addPods(peer.Pods)
		}
	}

	return sels
}

// selectorMatches is selectorMatches with the snapshot's compiled selectors. A selector the cache
// does not hold is compiled on the spot and not stored, since the cache is shared read-only.
func (s Snapshot) selectorMatches(sel *metav1.LabelSelector, lbls map[string]string) (bool, error) {
	if s.selectors == nil || sel == nil {
		return selectorMatches(sel, lbls)
	}
	c, ok := s.selectors.compiled[sel]
	if !ok {
		return selectorMatches(sel, lbls)
	}
	if c.err != nil {
		return false, fmt.Errorf("invalid label selector: %w", c.err)
	}

	return c.selector.Matches(labels.Set(lbls)), nil
}
