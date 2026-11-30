package engine

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// This file implements the NetworkPolicy semantics for one side of a connection. References:
// https://kubernetes.io/docs/concepts/services-networking/network-policies/ ("the docs" below)
// and the networking.k8s.io/v1 API reference. Comments marked "varco:" are decisions this
// project takes where upstream says nothing.

// kindNetworkPolicy is the object kind named in Gaps and Missing entries about policies.
const kindNetworkPolicy = "NetworkPolicy"

// outcome is the result of matching one rule part (a peer, a port) against a connection.
type outcome int

const (
	noMatch outcome = iota
	match
	unknown
)

// evaluateSide decides one direction for one pod group: the egress of self (the source) towards
// other, or the ingress of self (the destination) from other. dst is always the destination
// group, whose container ports resolve named ports in both directions, and port is the port on
// the destination pods. With a nil port the side collects in Ports what its allowing rules allow;
// the caller fills in the ports of a side that is not isolated.
func evaluateSide(snap Snapshot, dir Direction, self, other, dst PodGroup, port *Port) SideVerdict {
	side := SideVerdict{Direction: dir}

	// An address outside the cluster has no NetworkPolicy of its own.
	if self.Origin == OriginExternal {
		side.State = SideOutsideCluster

		return side
	}

	// Without the policies of the namespace there is no way to know whether the group is
	// isolated, so the side is unknown whatever the rules elsewhere say.
	if snap.hasGap(self.Namespace, kindNetworkPolicy) {
		side.State = SideUnknown
		side.Missing = []Missing{{Namespace: self.Namespace, Kind: kindNetworkPolicy}}

		return side
	}

	for i, p := range snap.Policies {
		// Docs: a policy selects pods in its own namespace only, through spec.podSelector, and
		// isolates them for the directions in its policy types.
		if p.Namespace != self.Namespace || !appliesTo(p, dir) {
			continue
		}
		selected, err := snap.selectorMatches(&snap.Policies[i].Spec.PodSelector, self.Labels)
		if err != nil {
			// varco: a selector the API server would reject cannot tell whether the group is
			// isolated, so the side cannot be decided.
			side.Missing = append(side.Missing, policyField(p, "spec.podSelector"))

			continue
		}
		if !selected {
			continue
		}
		side.Selecting = append(side.Selecting, snap.policyRef(i, p))

		if field, ok := snap.unsupportedField(p); ok {
			side.Missing = append(side.Missing, policyField(p, field))

			continue
		}
		allowing, ports, missing, warnings := matchRules(snap, i, p, dir, other, dst, port)
		side.Allowing = append(side.Allowing, allowing...)
		side.Ports = side.Ports.Union(ports)
		side.Missing = append(side.Missing, missing...)
		side.Warnings = append(side.Warnings, warnings...)
	}

	// Docs: policies are additive and there are no deny rules, so one allowing rule decides the
	// query port even when other rules could not be evaluated; Missing is kept to show what was
	// not evaluated. Without a query port an allowing rule proves only its own ports, and what
	// could not be evaluated might allow more, so the side is unknown and Ports a lower bound.
	// A side no policy selects is not isolated.
	switch {
	case len(side.Allowing) > 0 && (port != nil || len(side.Missing) == 0):
		side.State = SideAllowed
	case len(side.Missing) > 0:
		side.State = SideUnknown
	case len(side.Selecting) == 0:
		side.State = SideNotIsolated
	default:
		side.State = SideBlocked
	}

	return side
}

// appliesTo reports whether p isolates pods for dir. API reference, spec.policyTypes: when the
// field is empty, Ingress is always set and Egress is set only if the policy has egress rules.
func appliesTo(p networkingv1.NetworkPolicy, dir Direction) bool {
	if len(p.Spec.PolicyTypes) == 0 {
		return dir == DirectionIngress || len(p.Spec.Egress) > 0
	}

	return slices.Contains(p.Spec.PolicyTypes, networkingv1.PolicyType(dir))
}

// rule is an ingress or egress rule with the field paths used in Missing and warnings.
type rule struct {
	peers []networkingv1.NetworkPolicyPeer
	ports []networkingv1.NetworkPolicyPort
	// path is the rule's field path, peerPath the path of its peer list.
	path     string
	peerPath string
	// fixed holds rulePorts for a port list without named ports, which does not depend on the
	// destination pods and so is computed once per rule.
	fixed *rulePortSet
}

// namedPortsKey identifies a rule, by its address in the evaluation cache, and the destination
// group its named ports resolve on.
type namedPortsKey struct {
	rule *rule
	dst  string
}

// rulePortSet is the result of rulePorts.
type rulePortSet struct {
	set     PortSet
	outcome outcome
	field   string
}

func rulesOf(p networkingv1.NetworkPolicy, dir Direction) []rule {
	var rules []rule
	if dir == DirectionIngress {
		for i, r := range p.Spec.Ingress {
			path := fmt.Sprintf("spec.ingress[%d]", i)
			rules = append(rules, rule{peers: r.From, ports: r.Ports, path: path, peerPath: path + ".from"})
		}

		return rules
	}
	for i, r := range p.Spec.Egress {
		path := fmt.Sprintf("spec.egress[%d]", i)
		rules = append(rules, rule{peers: r.To, ports: r.Ports, path: path, peerPath: path + ".to"})
	}

	return rules
}

// rules returns the rules of the policy at index i of the snapshot for dir, from the evaluation
// cache when there is one: they are the same for every pod group pair.
func (s Snapshot) rules(i int, p networkingv1.NetworkPolicy, dir Direction) []rule {
	if s.selectors != nil {
		if rules, ok := s.selectors.rules[ruleKey{policy: i, dir: dir}]; ok {
			return rules
		}
	}

	return rulesOf(p, dir)
}

// rulePorts returns the ports r allows on dst: the precomputed set when r names no port, else
// from the goroutine's memo, since named ports resolve the same way for every source group.
func (s Snapshot) rulePorts(r *rule, dst PodGroup) (PortSet, outcome, string) {
	if r.fixed != nil {
		return r.fixed.set, r.fixed.outcome, r.fixed.field
	}
	if s.namedPorts == nil {
		return rulePorts(r.ports, dst.Ports)
	}
	key := namedPortsKey{rule: r, dst: dst.ID}
	got, ok := s.namedPorts[key]
	if !ok {
		got.set, got.outcome, got.field = rulePorts(r.ports, dst.Ports)
		s.namedPorts[key] = got
	}

	return got.set, got.outcome, got.field
}

// policyRef returns "namespace/name" for the policy at index i, from the evaluation cache when
// there is one.
func (s Snapshot) policyRef(i int, p networkingv1.NetworkPolicy) string {
	if s.selectors != nil {
		return s.selectors.refs[i]
	}

	return p.Namespace + "/" + p.Name
}

// withFixedPorts precomputes the port set of the rules whose port list names no port, since it
// does not depend on the destination pods.
func withFixedPorts(rules []rule) []rule {
	for i, r := range rules {
		named := slices.ContainsFunc(r.ports, func(e networkingv1.NetworkPolicyPort) bool {
			return e.Port != nil && e.Port.Type == intstr.String
		})
		if !named {
			set, result, field := rulePorts(r.ports, nil)
			rules[i].fixed = &rulePortSet{set: set, outcome: result, field: field}
		}
	}

	return rules
}

// matchRules returns the rules of p, for dir, that allow the connection. A rule allows it when
// one of its peers matches other and one of its ports matches port; an empty peer list or port
// list matches everything (API reference, NetworkPolicyIngressRule and NetworkPolicyEgressRule).
// With a nil port a rule allows the connection when its peers match and its ports are not empty,
// and the returned set is the union of the ports the allowing rules name.
// Peers are matched first, so a rule that cannot apply to other never makes the side unknown
// because of a port entry varco cannot evaluate.
func matchRules(
	snap Snapshot, policyIndex int, p networkingv1.NetworkPolicy, dir Direction, other, dst PodGroup, port *Port,
) ([]RuleRef, PortSet, []Missing, []string) {
	ref := snap.policyRef(policyIndex, p)
	var (
		allowing []RuleRef
		allowed  PortSet
		missing  []Missing
		warnings []string
	)
	rules := snap.rules(policyIndex, p, dir)
	for i := range rules {
		r := &rules[i]
		peerIndex, peerOutcome, peerMissing, peerWarnings := matchPeers(
			snap,
			p.Namespace,
			ref,
			r.peers,
			other,
			r.peerPath,
		)
		if peerOutcome == noMatch {
			warnings = append(warnings, peerWarnings...)

			continue
		}

		var (
			portIndex   *int
			portOutcome outcome
			field       string
			ports       PortSet
		)
		if port != nil {
			portIndex, portOutcome, field = matchPorts(r.ports, *port, dst.Ports)
		} else {
			ports, portOutcome, field = snap.rulePorts(r, dst)
		}
		switch {
		case portOutcome == noMatch:
			continue
		case portOutcome == unknown:
			missing = append(missing, policyField(p, r.path+field))
		case peerOutcome == unknown:
			missing = append(missing, peerMissing...)
		default:
			allowing = append(allowing, RuleRef{
				Layer: LayerNetworkPolicy, Policy: ref, Direction: dir, Rule: i, Peer: peerIndex, Port: portIndex,
			})
			allowed = allowed.Union(ports)
		}
		warnings = append(warnings, peerWarnings...)
	}

	return allowing, allowed, missing, warnings
}

// rulePorts returns the ports a rule's port list allows on the destination pods: every port when
// the list is empty, otherwise the union of its entries. Like matchPorts, an entry with a protocol
// other than TCP, UDP and SCTP gives unknown with its path, unless another entry allows a port.
func rulePorts(entries []networkingv1.NetworkPolicyPort, dstPorts []corev1.ContainerPort) (PortSet, outcome, string) {
	if len(entries) == 0 {
		return AllPorts(), match, ""
	}
	var (
		set         PortSet
		unsupported string
	)
	for k, entry := range entries {
		// API reference: a port entry without protocol means TCP.
		protocol := corev1.ProtocolTCP
		if entry.Protocol != nil && *entry.Protocol != "" {
			protocol = *entry.Protocol
		}
		if !slices.Contains(protocols(), protocol) {
			if unsupported == "" {
				unsupported = fmt.Sprintf(".ports[%d].protocol", k)
			}

			continue
		}
		set = set.Union(portEntrySet(entry, protocol, dstPorts))
	}
	switch {
	case !set.IsEmpty():
		return set, match, ""
	case unsupported != "":
		return PortSet{}, unknown, unsupported
	default:
		return PortSet{}, noMatch, ""
	}
}

// matchPorts returns the index of the first port entry that contains port, or match with a nil
// index when the list is empty. A protocol other than TCP, UDP and SCTP cannot be evaluated: it
// gives unknown with the path of the first such field, unless another entry matches.
func matchPorts(
	entries []networkingv1.NetworkPolicyPort, port Port, dstPorts []corev1.ContainerPort,
) (*int, outcome, string) {
	if len(entries) == 0 {
		return nil, match, ""
	}
	unsupported := ""
	for k, entry := range entries {
		// API reference: a port entry without protocol means TCP.
		protocol := corev1.ProtocolTCP
		if entry.Protocol != nil && *entry.Protocol != "" {
			protocol = *entry.Protocol
		}
		if !slices.Contains(protocols(), protocol) {
			if unsupported == "" {
				unsupported = fmt.Sprintf(".ports[%d].protocol", k)
			}

			continue
		}
		if from, to, ok := portEntryRange(entry, protocol, dstPorts); ok &&
			protocol == port.Protocol && from <= port.Number && port.Number <= to {
			return &k, match, ""
		}
	}
	if unsupported != "" {
		return nil, unknown, unsupported
	}

	return nil, noMatch, ""
}

// portEntrySet returns the ports one NetworkPolicyPort allows on the destination pods.
func portEntrySet(
	entry networkingv1.NetworkPolicyPort,
	protocol corev1.Protocol,
	dstPorts []corev1.ContainerPort,
) PortSet {
	from, to, ok := portEntryRange(entry, protocol, dstPorts)
	if !ok {
		return PortSet{}
	}

	return PortRangeSet(protocol, from, to)
}

// portEntryRange returns the inclusive range of ports one NetworkPolicyPort allows on the
// destination pods, and false when it allows none. It builds no set, so matching one query port
// costs no allocation.
func portEntryRange(
	entry networkingv1.NetworkPolicyPort,
	protocol corev1.Protocol,
	dstPorts []corev1.ContainerPort,
) (int32, int32, bool) {
	switch {
	case entry.Port == nil:
		// API reference: without port, the entry matches every port of its protocol.
		return minPort, maxPort, true
	case entry.Port.Type == intstr.String:
		// A named port is resolved on the destination pod: the container port with that name and
		// the entry's protocol. A pod without it is not matched by the entry.
		for _, cp := range dstPorts {
			if cp.Name == entry.Port.StrVal && containerProtocol(cp) == protocol {
				return cp.ContainerPort, cp.ContainerPort, true
			}
		}

		return 0, 0, false
	default:
		// API reference: endPort extends a numbered port to an inclusive range.
		end := entry.Port.IntVal
		if entry.EndPort != nil {
			end = *entry.EndPort
		}

		return entry.Port.IntVal, end, entry.Port.IntVal <= end
	}
}

// matchPeers returns the index of the first peer that matches other, or match with a nil index
// when the list is empty. When no peer matches but one could not be evaluated, the outcome is
// unknown with what was missing. Warnings of the peers looked at are returned whatever the
// outcome, since a near miss (a range only partly inside an ipBlock) is worth reporting.
func matchPeers(
	snap Snapshot, policyNS, ref string, peers []networkingv1.NetworkPolicyPeer, other PodGroup, path string,
) (*int, outcome, []Missing, []string) {
	if len(peers) == 0 {
		return nil, match, nil, nil
	}
	var (
		missing  []Missing
		warnings []string
	)
	for j, peer := range peers {
		result, peerMissing, warning := matchPeer(snap, policyNS, ref, peer, other, fmt.Sprintf("%s[%d]", path, j))
		if warning != "" {
			warnings = append(warnings, warning)
		}
		switch result {
		case match:
			return &j, match, nil, warnings
		case unknown:
			missing = append(missing, peerMissing...)
		case noMatch:
		}
	}
	if len(missing) > 0 {
		return nil, unknown, missing, warnings
	}

	return nil, noMatch, nil, warnings
}

// matchPeer matches one NetworkPolicyPeer against other. ref and path name the policy and the
// peer in warnings and missing fields.
func matchPeer(
	snap Snapshot, policyNS, ref string, peer networkingv1.NetworkPolicyPeer, other PodGroup, path string,
) (outcome, []Missing, string) {
	if peer.IPBlock != nil {
		return matchIPBlock(*peer.IPBlock, other, ref, path+".ipBlock")
	}
	// Selectors select pods, and an external address is not a pod.
	if other.Origin == OriginExternal {
		return noMatch, nil, ""
	}

	if peer.NamespaceSelector == nil {
		// Docs: a peer with only podSelector selects pods in the policy's own namespace.
		if peer.PodSelector == nil || other.Namespace != policyNS {
			return noMatch, nil, ""
		}

		return matchSelector(snap, peer.PodSelector, other.Labels, ref, path+".podSelector")
	}

	// Docs: a namespaceSelector selects whole namespaces; together with a podSelector in the
	// same peer, it selects the pods matching podSelector inside those namespaces.
	nsOutcome, missing := matchNamespace(snap, peer.NamespaceSelector, other.Namespace, ref, path+".namespaceSelector")
	if nsOutcome == noMatch || peer.PodSelector == nil {
		return nsOutcome, missing, ""
	}
	podOutcome, podMissing, _ := matchSelector(snap, peer.PodSelector, other.Labels, ref, path+".podSelector")
	if nsOutcome == unknown && podOutcome != noMatch {
		return unknown, append(missing, podMissing...), ""
	}

	return podOutcome, podMissing, ""
}

// matchNamespace matches a namespaceSelector against the namespace called name. When the
// Namespace object could not be read only kubernetes.io/metadata.name is known:
// the selector is decided by that label alone if it uses no other, a failing name requirement
// still rules the namespace out, and anything else is unknown.
func matchNamespace(snap Snapshot, sel *metav1.LabelSelector, name, ref, path string) (outcome, []Missing) {
	labels, complete := snap.cachedNamespaceLabels(name)
	if complete || !usesOtherThanNameLabel(sel) {
		result, missing, _ := matchSelector(snap, sel, labels, ref, path)

		return result, missing
	}
	if ok, err := selectorMatches(nameRequirements(sel), labels); err == nil && !ok {
		return noMatch, nil
	}

	return unknown, []Missing{{Kind: "Namespace", Name: name}}
}

// nameRequirements keeps only the parts of sel about kubernetes.io/metadata.name.
func nameRequirements(sel *metav1.LabelSelector) *metav1.LabelSelector {
	out := &metav1.LabelSelector{}
	if v, ok := sel.MatchLabels[namespaceNameLabel]; ok {
		out.MatchLabels = map[string]string{namespaceNameLabel: v}
	}
	for _, req := range sel.MatchExpressions {
		if req.Key == namespaceNameLabel {
			out.MatchExpressions = append(out.MatchExpressions, req)
		}
	}

	return out
}

// matchSelector wraps selectorMatches for a selector inside a policy: an invalid selector makes
// the peer unknown, naming its field.
func matchSelector(
	snap Snapshot, sel *metav1.LabelSelector, labels map[string]string, ref, path string,
) (outcome, []Missing, string) {
	ok, err := snap.selectorMatches(sel, labels)
	if err != nil {
		return unknown, []Missing{refField(ref, path)}, ""
	}
	if ok {
		return match, nil, ""
	}

	return noMatch, nil, ""
}

// usesOtherThanNameLabel reports whether sel looks at a namespace label other than
// kubernetes.io/metadata.name, which is the only one known without reading the Namespace.
func usesOtherThanNameLabel(sel *metav1.LabelSelector) bool {
	for key := range sel.MatchLabels {
		if key != namespaceNameLabel {
			return true
		}
	}
	for _, req := range sel.MatchExpressions {
		if req.Key != namespaceNameLabel {
			return true
		}
	}

	return false
}

// matchIPBlock matches an ipBlock peer: the address must be inside cidr and outside every
// except range (API reference, IPBlock).
//
// For a pod the addresses are its IPs. Whether ipBlock applies to pod IPs is left to the network
// plugin by upstream; varco counts the match, as kube-network-policies does, and warns. Pods of
// one group share their ipBlock matches, so the first pod decides, and a pod
// built from a template has no IP and never matches. varco: a dual-stack pod whose addresses fall
// on both sides of the block is unknown, since the answer depends on the IP family in use.
//
// For an external target the address is a range. varco: it matches when the whole range is
// inside the block and outside the excepts, does not match when it is entirely outside, and is
// unknown otherwise, since some of its addresses are allowed and some are not.
func matchIPBlock(block networkingv1.IPBlock, other PodGroup, ref, path string) (outcome, []Missing, string) {
	cidr, excepts, ok := parseIPBlock(block)
	if !ok {
		return unknown, []Missing{refField(ref, path)}, ""
	}

	if other.Origin == OriginExternal {
		return matchRange(cidr, excepts, other.CIDR.Masked(), ref, path)
	}

	if len(other.Pods) == 0 || len(other.Pods[0].IPs) == 0 {
		return noMatch, nil, ""
	}
	var inside, outside bool
	for _, ip := range other.Pods[0].IPs {
		if ipBlockContains(cidr, excepts, ip) {
			inside = true
		} else {
			outside = true
		}
	}
	switch {
	case inside && outside:
		return unknown, []Missing{refField(ref, path)}, fmt.Sprintf(
			"%s %s matches only some IPs of the dual-stack pods %s; the result depends on the IP family in use",
			ref, path, other.ID)
	case inside:
		return match, nil, fmt.Sprintf(
			"%s %s matched a pod IP; whether ipBlock applies to pod IPs depends on the network plugin", ref, path)
	default:
		return noMatch, nil, ""
	}
}

// matchRange matches an external address range against an ipBlock (see matchIPBlock).
func matchRange(
	cidr netip.Prefix,
	excepts []netip.Prefix,
	target netip.Prefix,
	ref, path string,
) (outcome, []Missing, string) {
	partial := func(part netip.Prefix) (outcome, []Missing, string) {
		return unknown, []Missing{refField(ref, path)}, fmt.Sprintf(
			"%s %s covers only part of %s (%s); the result depends on the address used", ref, path, target, part)
	}
	if !containsPrefix(cidr, target) {
		if cidr.Overlaps(target) {
			return partial(cidr)
		}

		return noMatch, nil, ""
	}
	for _, ex := range excepts {
		if containsPrefix(ex, target) {
			return noMatch, nil, ""
		}
		if ex.Overlaps(target) {
			return partial(ex)
		}
	}

	return match, nil, ""
}

// parseIPBlock parses an ipBlock. ok is false when a CIDR does not parse; the API server
// rejects such policies, so they only come from unvalidated manifests.
func parseIPBlock(block networkingv1.IPBlock) (netip.Prefix, []netip.Prefix, bool) {
	cidr, err := netip.ParsePrefix(block.CIDR)
	if err != nil {
		return netip.Prefix{}, nil, false
	}
	excepts := make([]netip.Prefix, 0, len(block.Except))
	for _, e := range block.Except {
		ex, exErr := netip.ParsePrefix(e)
		if exErr != nil {
			return netip.Prefix{}, nil, false
		}
		excepts = append(excepts, ex.Masked())
	}

	return cidr.Masked(), excepts, true
}

func ipBlockContains(cidr netip.Prefix, excepts []netip.Prefix, ip netip.Addr) bool {
	ip = ip.Unmap()
	if !cidr.Contains(ip) {
		return false
	}

	return !slices.ContainsFunc(excepts, func(ex netip.Prefix) bool { return ex.Contains(ip) })
}

// containsPrefix reports whether outer contains every address of inner.
func containsPrefix(outer, inner netip.Prefix) bool {
	return outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}

func containerProtocol(cp corev1.ContainerPort) corev1.Protocol {
	if cp.Protocol == "" {
		return corev1.ProtocolTCP
	}

	return cp.Protocol
}

func policyField(p networkingv1.NetworkPolicy, field string) Missing {
	return Missing{Namespace: p.Namespace, Kind: kindNetworkPolicy, Name: p.Name, Field: field}
}

// refField is policyField for a policy reference: "namespace/name" for a NetworkPolicy, the
// name alone for a cluster-scoped ClusterNetworkPolicy.
func refField(ref, field string) Missing {
	ns, name, namespaced := strings.Cut(ref, "/")
	if !namespaced {
		return Missing{Kind: kindClusterNetworkPolicy, Name: ref, Field: field}
	}

	return Missing{Namespace: ns, Kind: kindNetworkPolicy, Name: name, Field: field}
}

// hasGap reports whether a list of kind in namespace was forbidden.
func (s Snapshot) hasGap(namespace, kind string) bool {
	return slices.ContainsFunc(s.Gaps, func(g Gap) bool {
		return g.Namespace == namespace && g.Kind == kind && g.Name == ""
	})
}

// objectForbidden reports whether reading t's own object was forbidden: the named read of a
// controller, or the pod list for a pod.
func (s Snapshot) objectForbidden(t Target) bool {
	if t.Kind == KindPod {
		return s.hasGap(t.Namespace, "Pod")
	}

	return slices.Contains(s.Gaps, Gap{Namespace: t.Namespace, Kind: string(t.Kind), Name: t.Name})
}

// unsupportedField returns the unknown field of p when p is listed in Unsupported.
func (s Snapshot) unsupportedField(p networkingv1.NetworkPolicy) (string, bool) {
	for _, u := range s.Unsupported {
		if u.Namespace == p.Namespace && u.Name == p.Name {
			return u.Field, true
		}
	}

	return "", false
}
