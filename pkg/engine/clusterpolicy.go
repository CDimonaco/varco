package engine

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	npav1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"
)

// This file matches ClusterNetworkPolicy subjects, peers and protocols against pod groups.
// Reference: the field documentation in apis/v1beta1/clusternetworkpolicy_types.go of
// sigs.k8s.io/network-policy-api v0.3.1 ("the types" below). The order in which tiers, priorities
// and rules are walked is not here: this file only says whether one rule matches.

// kindClusterNetworkPolicy is the object kind named in Gaps and Missing entries about
// ClusterNetworkPolicies.
const kindClusterNetworkPolicy = "ClusterNetworkPolicy"

// clusterRule is one ingress or egress rule of a ClusterNetworkPolicy, with the peers of both
// directions in one shape. The pointers in it point into the snapshot, so the selector cache
// finds them.
type clusterRule struct {
	name      string
	action    npav1beta1.ClusterNetworkPolicyRuleAction
	peers     []clusterPeer
	protocols []npav1beta1.ClusterNetworkPolicyProtocol
	// path is the rule's field path, for example "spec.ingress[2]".
	path string
	// peerPath is the field holding the peers, "from" or "to".
	peerPath string
}

// clusterPeer is a ClusterNetworkPolicy peer. Ingress peers only have namespaces and pods.
type clusterPeer struct {
	namespaces  *metav1.LabelSelector
	pods        *npav1beta1.NamespacedPod
	nodes       *metav1.LabelSelector
	networks    []npav1beta1.CIDR
	domainNames []npav1beta1.DomainName
}

// clusterRules returns the rules of p for dir. p must point into the snapshot.
func clusterRules(p *npav1beta1.ClusterNetworkPolicy, dir Direction) []clusterRule {
	var rules []clusterRule
	if dir == DirectionIngress {
		for i := range p.Spec.Ingress {
			r := &p.Spec.Ingress[i]
			peers := make([]clusterPeer, 0, len(r.From))
			for _, peer := range r.From {
				peers = append(peers, clusterPeer{namespaces: peer.Namespaces, pods: peer.Pods})
			}
			rules = append(rules, clusterRule{
				name: r.Name, action: r.Action, peers: peers, protocols: r.Protocols,
				path: fmt.Sprintf("spec.ingress[%d]", i), peerPath: "from",
			})
		}

		return rules
	}
	for i := range p.Spec.Egress {
		r := &p.Spec.Egress[i]
		peers := make([]clusterPeer, 0, len(r.To))
		for _, peer := range r.To {
			peers = append(peers, clusterPeer{
				namespaces: peer.Namespaces, pods: peer.Pods, nodes: peer.Nodes,
				networks: peer.Networks, domainNames: peer.DomainNames,
			})
		}
		rules = append(rules, clusterRule{
			name: r.Name, action: r.Action, peers: peers, protocols: r.Protocols,
			path: fmt.Sprintf("spec.egress[%d]", i), peerPath: "to",
		})
	}

	return rules
}

// clusterSubjectSelects reports whether the subject of p selects the pods of g. The types: a
// subject selects by namespaces, or by namespaces and pods together, and never selects
// host-network pods, which the resolver has already excluded. An external group has no pods.
func clusterSubjectSelects(snap Snapshot, p *npav1beta1.ClusterNetworkPolicy, g PodGroup) (outcome, []Missing) {
	if g.Origin == OriginExternal {
		return noMatch, nil
	}
	subject := &p.Spec.Subject
	switch {
	case subject.Namespaces != nil && subject.Pods != nil:
		// The types allow exactly one field (MaxProperties=1). Only a manifest the API server would
		// refuse holds both, and varco does not pick one.
		return unknown, []Missing{refField(p.Name, "spec.subject")}
	case subject.Namespaces != nil:
		return matchNamespace(snap, subject.Namespaces, g.Namespace, p.Name, "spec.subject.namespaces")
	case subject.Pods != nil:
		return matchNamespacedPod(snap, subject.Pods, g, p.Name, "spec.subject.pods")
	default:
		// The types require exactly one field. None known means a newer CRD whose subject varco
		// cannot read, so which pods it selects is unknown.
		return unknown, []Missing{refField(p.Name, "spec.subject")}
	}
}

// matchNamespacedPod matches a namespaces-and-pods selector pair against g: the types say it
// selects the pods matching podSelector in the namespaces matching namespaceSelector.
func matchNamespacedPod(
	snap Snapshot,
	np *npav1beta1.NamespacedPod,
	g PodGroup,
	ref, path string,
) (outcome, []Missing) {
	nsOutcome, missing := matchNamespace(snap, &np.NamespaceSelector, g.Namespace, ref, path+".namespaceSelector")
	if nsOutcome == noMatch {
		return noMatch, nil
	}
	podOutcome, podMissing, _ := matchSelector(snap, &np.PodSelector, g.Labels, ref, path+".podSelector")
	if nsOutcome == unknown && podOutcome != noMatch {
		return unknown, append(missing, podMissing...)
	}

	return podOutcome, podMissing
}

// clusterRuleMatch is the result of matching one ClusterNetworkPolicy rule against a connection.
type clusterRuleMatch struct {
	result outcome
	// action is the action to apply when result is match. It differs from the rule's own action
	// only for a fail-closed Pass rule, which denies.
	action npav1beta1.ClusterNetworkPolicyRuleAction
	// peer and port are the indexes of a matching peer and of the first matching protocol entry;
	// port is nil when the rule has no protocols, and both are nil for a fail-closed rule.
	peer, port *int
	missing    []Missing
	warnings   []string
}

// matchClusterRule matches rule r of the ClusterNetworkPolicy called name against a connection
// with other, on port of the destination group dst.
func matchClusterRule(snap Snapshot, name string, r clusterRule, other, dst PodGroup, port Port) clusterRuleMatch {
	m := matchClusterRuleAs(snap, name, r, other, dst, port)
	// The types: the action is one of Accept, Deny and Pass. Another one comes from a manifest the
	// API server would refuse, or a newer CRD, and what the rule does is unknown once it matches.
	known := []npav1beta1.ClusterNetworkPolicyRuleAction{
		npav1beta1.ClusterNetworkPolicyRuleActionAccept,
		npav1beta1.ClusterNetworkPolicyRuleActionDeny,
		npav1beta1.ClusterNetworkPolicyRuleActionPass,
	}
	if m.result == match && !slices.Contains(known, r.action) {
		return clusterRuleMatch{
			result: unknown, missing: []Missing{refField(name, r.path+".action")}, warnings: m.warnings,
		}
	}

	return m
}

// matchClusterRuleAs matches r as matchClusterRule does, taking the action as written.
func matchClusterRuleAs(snap Snapshot, name string, r clusterRule, other, dst PodGroup, port Port) clusterRuleMatch {
	for j, peer := range r.peers {
		// The types allow exactly one field per peer (MaxProperties=1); varco does not pick one
		// of several.
		if peer.fields() > 1 {
			return clusterRuleMatch{
				result: unknown, missing: []Missing{refField(name, fmt.Sprintf("%s.%s[%d]", r.path, r.peerPath, j))},
			}
		}
	}
	for j, peer := range r.peers {
		if !peer.empty() {
			continue
		}
		// The types, on the peer: with no known field the CRD is newer than the reader, and the
		// whole rule fails closed, whatever its other peers match. An Accept rule matches nothing,
		// a Deny or Pass rule becomes a rule that denies all traffic.
		warnings := []string{fmt.Sprintf("ClusterNetworkPolicy %s %s.%s[%d] has no field this release knows;"+
			" the rule fails closed", name, r.path, r.peerPath, j)}
		if r.action == npav1beta1.ClusterNetworkPolicyRuleActionAccept {
			return clusterRuleMatch{result: noMatch, warnings: warnings}
		}

		return clusterRuleMatch{
			result:   match,
			action:   npav1beta1.ClusterNetworkPolicyRuleActionDeny,
			warnings: warnings,
		}
	}

	// Networks peers are matched together, since a dual-stack pod may have one address in one
	// peer and the other address in another; every other peer is matched on its own.
	peerIdx, peerResult, missing, warning := matchNetworkPeers(r, other, name)
	var warnings []string
	if warning != "" {
		warnings = append(warnings, warning)
	}
	for j, peer := range r.peers {
		if peerResult == match {
			break
		}
		if len(peer.networks) > 0 {
			continue
		}
		result, peerMissing := matchClusterPeer(
			snap,
			name,
			peer,
			other,
			fmt.Sprintf("%s.%s[%d]", r.path, r.peerPath, j),
		)
		switch result {
		case match:
			peerIdx, peerResult, missing = &j, match, nil
		case unknown:
			peerResult = unknown
			missing = append(missing, peerMissing...)
		case noMatch:
		}
	}
	if peerResult == noMatch {
		return clusterRuleMatch{result: noMatch, warnings: warnings}
	}

	portIdx, portResult, field := matchClusterProtocols(r.protocols, port, dst)
	switch {
	case portResult == noMatch:
		return clusterRuleMatch{result: noMatch, warnings: warnings}
	case portResult == unknown:
		missing = append(missing, refField(name, r.path+field))

		return clusterRuleMatch{result: unknown, missing: missing, warnings: warnings}
	case peerResult == unknown:
		return clusterRuleMatch{result: unknown, missing: missing, warnings: warnings}
	default:
		return clusterRuleMatch{result: match, action: r.action, peer: peerIdx, port: portIdx, warnings: warnings}
	}
}

// empty reports whether the peer has no field this release knows.
func (p clusterPeer) empty() bool {
	return p.fields() == 0
}

// fields counts the fields of the peer this release knows.
func (p clusterPeer) fields() int {
	n := 0
	for _, set := range []bool{
		p.namespaces != nil, p.pods != nil, p.nodes != nil, len(p.networks) > 0, len(p.domainNames) > 0,
	} {
		if set {
			n++
		}
	}

	return n
}

// matchClusterPeer matches one peer other than networks against other.
func matchClusterPeer(snap Snapshot, name string, peer clusterPeer, other PodGroup, path string) (outcome, []Missing) {
	switch {
	case peer.namespaces != nil:
		// Namespaces and pods peers select pods, and an external address is not a pod.
		if other.Origin == OriginExternal {
			return noMatch, nil
		}

		return matchNamespace(snap, peer.namespaces, other.Namespace, name, path+".namespaces")
	case peer.pods != nil:
		if other.Origin == OriginExternal {
			return noMatch, nil
		}

		return matchNamespacedPod(snap, peer.pods, other, name, path+".pods")
	case peer.nodes != nil:
		// varco reads no Node objects, so it cannot tell node IPs apart from the others.
		return unknown, []Missing{refField(name, path+".nodes")}
	default:
		// domainNames, the only field left (see empty): which addresses a domain name stands for
		// is decided by DNS at connection time.
		return unknown, []Missing{refField(name, path+".domainNames")}
	}
}

// networkEntry is one CIDR of a networks peer, with its peer index and field path.
type networkEntry struct {
	peer int
	path string
	cidr netip.Prefix
}

// matchNetworkPeers matches the networks peers of r against other. The types: networks select by
// CIDR and, unlike a NetworkPolicy ipBlock, are checked against cluster-internal traffic too, so
// they match pod IPs. It returns noMatch when the rule has no networks peer.
func matchNetworkPeers(r clusterRule, other PodGroup, name string) (*int, outcome, []Missing, string) {
	entries, missing := networkEntries(r, name)
	unknownOr := func(result outcome) outcome {
		if result == noMatch && len(missing) > 0 {
			return unknown
		}

		return result
	}

	switch {
	case len(entries) == 0:
		return nil, unknownOr(noMatch), missing, ""
	case other.Origin == OriginExternal:
		var warning string
		for _, e := range entries {
			result, m, w := matchRange(e.cidr, nil, other.CIDR.Masked(), name, e.path)
			warning = cmp.Or(warning, w)
			if result == match {
				return &e.peer, match, nil, warning
			}
			missing = append(missing, m...)
		}

		return nil, unknownOr(noMatch), missing, warning
	case len(other.Pods) == 0 || len(other.Pods[0].IPs) == 0:
		// A pod built from a template has no IP yet: whether it will fall in a range is unknown.
		for _, e := range entries {
			missing = append(missing, refField(name, e.path))
		}

		return nil, unknown, missing, ""
	}

	// Pods of one group fall in the same networks ranges (ipBlockRanges), so the first pod speaks
	// for the group. The rule matches a connection when some entry holds the address in use, so
	// a dual-stack pod is matched when each of its addresses is in some entry, and depends on the
	// IP family when only some are.
	first, covered := coveringPeer(entries, other.Pods[0].IPs)
	switch {
	case covered == len(other.Pods[0].IPs):
		return first, match, nil, ""
	case covered > 0:
		for _, e := range entries {
			missing = append(missing, refField(name, e.path))
		}

		return nil, unknown, missing, fmt.Sprintf("ClusterNetworkPolicy %s %s.%s covers only some IPs of the"+
			" dual-stack pods %s; the result depends on the IP family in use", name, r.path, r.peerPath, other.ID)
	default:
		return nil, unknownOr(noMatch), missing, ""
	}
}

// networkEntries returns the CIDRs of the networks peers of r, and a Missing entry for each one
// that does not parse.
func networkEntries(r clusterRule, name string) ([]networkEntry, []Missing) {
	var (
		entries []networkEntry
		missing []Missing
	)
	for j, peer := range r.peers {
		for k, n := range peer.networks {
			path := fmt.Sprintf("%s.%s[%d].networks[%d]", r.path, r.peerPath, j, k)
			cidr, err := netip.ParsePrefix(string(n))
			if err != nil {
				missing = append(missing, refField(name, path))

				continue
			}
			entries = append(entries, networkEntry{peer: j, path: path, cidr: cidr.Masked()})
		}
	}

	return entries, missing
}

// coveringPeer returns how many of ips fall in some entry, and the peer of the entry holding the
// first one that does.
func coveringPeer(entries []networkEntry, ips []netip.Addr) (*int, int) {
	var (
		first   *int
		covered int
	)
	for _, ip := range ips {
		i := slices.IndexFunc(entries, func(e networkEntry) bool { return e.cidr.Contains(ip) })
		if i < 0 {
			continue
		}
		if first == nil {
			first = &entries[i].peer
		}
		covered++
	}

	return first, covered
}

// matchClusterProtocols returns the index of the first protocol entry that matches port on the
// destination group, or match with a nil index when the list is empty: the types say a rule
// without protocols does not match on protocol attributes at all.
func matchClusterProtocols(
	entries []npav1beta1.ClusterNetworkPolicyProtocol, port Port, dst PodGroup,
) (*int, outcome, string) {
	if len(entries) == 0 {
		return nil, match, ""
	}
	unsupported := ""
	for k, e := range entries {
		if e.DestinationNamedPort != "" {
			// Like a NetworkPolicy named port: the container port with that name on the
			// destination pod, with that port's own protocol. A pod without it is not matched.
			for _, cp := range dst.Ports {
				if cp.Name == e.DestinationNamedPort && cp.ContainerPort == port.Number &&
					containerProtocol(cp) == port.Protocol {
					return &k, match, ""
				}
			}

			continue
		}
		protocol, from, to, known := protocolRange(e)
		if !known {
			// A field missing where the types require one means a newer CRD.
			unsupported = cmp.Or(unsupported, fmt.Sprintf(".protocols[%d]", k))

			continue
		}
		if port.Protocol == protocol && from <= port.Number && port.Number <= to {
			return &k, match, ""
		}
	}
	if unsupported != "" {
		return nil, unknown, unsupported
	}

	return nil, noMatch, ""
}

// protocolRange returns the protocol and the inclusive port range of a tcp, udp or sctp entry,
// and false for an entry varco cannot read. The types require destinationPort in each protocol
// and exactly one of number and range in it, so an entry without them comes from a newer CRD.
func protocolRange(e npav1beta1.ClusterNetworkPolicyProtocol) (corev1.Protocol, int32, int32, bool) {
	var (
		protocol corev1.Protocol
		dp       *npav1beta1.Port
	)
	switch {
	case e.TCP != nil:
		protocol, dp = corev1.ProtocolTCP, e.TCP.DestinationPort
	case e.UDP != nil:
		protocol, dp = corev1.ProtocolUDP, e.UDP.DestinationPort
	case e.SCTP != nil:
		protocol, dp = corev1.ProtocolSCTP, e.SCTP.DestinationPort
	default:
		return "", 0, 0, false
	}
	switch {
	case dp == nil || (dp.Range == nil && dp.Number == 0):
		return "", 0, 0, false
	case dp.Range != nil:
		return protocol, dp.Range.Start, dp.Range.End, true
	default:
		return protocol, dp.Number, dp.Number, true
	}
}
