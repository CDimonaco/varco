package engine

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	npav1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"
)

// This file walks the policy layers for one side of a connection. Reference: the Tier, Priority
// and Action documentation in apis/v1beta1/clusternetworkpolicy_types.go of
// sigs.k8s.io/network-policy-api v0.3.1 ("the types" below). Layers run in order: Admin tier
// ClusterNetworkPolicies, NetworkPolicies, Baseline tier ClusterNetworkPolicies, then the default,
// which allows.

// Kinds of the earlier policy.networking.k8s.io/v1alpha1 API, which varco detects and does not
// evaluate.
const (
	kindAdminNetworkPolicy         = "AdminNetworkPolicy"
	kindBaselineAdminNetworkPolicy = "BaselineAdminNetworkPolicy"
)

// evaluateSide decides one direction for one pod group: the egress of self (the source) towards
// other, or the ingress of self (the destination) from other. dst is always the destination
// group, whose container ports resolve named ports in both directions, and port is the port on
// the destination pods. With a nil port the side collects in Ports what it allows; the caller
// fills in the ports of a side that is not isolated.
func evaluateSide(snap Snapshot, dir Direction, self, other, dst PodGroup, port *Port) SideVerdict {
	side := walkLayers(snap, dir, self, other, dst, port)
	if side.State == SideOutsideCluster {
		return side
	}
	// A forbidden list or the earlier admin policies may override any layer. The side keeps what
	// the evaluated layers say, and the pair is made undetermined (incompleteClusterPolicies).
	side.Missing = append(side.Missing, snap.clusterMissing()...)

	return side
}

// walkLayers runs the layers in order for evaluateSide.
func walkLayers(snap Snapshot, dir Direction, self, other, dst PodGroup, port *Port) SideVerdict {
	side := evaluateNetworkPolicies(snap, dir, self, other, dst, port)
	if side.State == SideOutsideCluster {
		return side
	}
	switch side.State {
	case SideAllowed, SideBlocked:
		side.Layer = LayerNetworkPolicy
	case SideNotIsolated:
		side.Layer = LayerDefault
	case SideUnknown, SideOutsideCluster:
	}

	admin, baseline := snap.clusterPoliciesFor(dir, self)
	for _, t := range [][]clusterCandidate{admin, baseline} {
		for _, c := range t {
			side.ClusterSelecting = append(side.ClusterSelecting, ClusterPolicyRef{Name: c.policy.Name, Layer: c.layer})
		}
	}
	if len(side.ClusterSelecting) == 0 {
		return side
	}
	// A policy that varco cannot place in the walk, such as one of a tier it does not know, may
	// decide before any other, so the side is unknown whatever the others say.
	var upfront []Missing
	for _, c := range slices.Concat(admin, baseline) {
		upfront = append(upfront, c.upfront...)
	}
	if len(upfront) > 0 {
		side.State, side.Layer, side.Allowing, side.Ports, side.Missing = SideUnknown, "", nil, PortSet{}, upfront

		return side
	}
	if port == nil {
		return walkPortSet(snap, dir, self, other, dst, side, slices.Concat(admin, baseline))
	}

	// The types, Tier: the Admin tier is evaluated before NetworkPolicies, and a final action
	// there decides the side, so the NetworkPolicies are not consulted.
	np := side
	side.State, side.Layer, side.Allowing, side.Missing, side.Warnings = "", "", nil, nil, nil
	decided, passed := walkTier(snap, LayerAdmin, admin, dir, other, dst, *port, &side)
	if decided {
		return side
	}
	// The types: the NetworkPolicy tier decides for pods a NetworkPolicy selects in this
	// direction. A side whose NetworkPolicies could not be read may be selected, so it stays
	// unknown.
	if len(np.Selecting) > 0 || np.State == SideUnknown {
		np.ClusterSelecting, np.Passed = side.ClusterSelecting, passed
		np.Warnings = append(np.Warnings, side.Warnings...)
		side = np

		return side
	}
	// The types: the Baseline tier applies to pods no NetworkPolicy selects, then the default
	// allows.
	decided, _ = walkTier(snap, LayerBaseline, baseline, dir, other, dst, *port, &side)
	if !decided {
		side.State, side.Layer = SideNotIsolated, LayerDefault
	}

	return side
}

// walkPortSet answers a side without a query port. The types decide each connection, so each
// port, on its own in the Tier order walkLayers follows: the port space is cut where any rule's
// ports start or end, every piece is walked with one of its ports, since every port of a piece
// meets the same rules, and the pieces are put back together. The answer is the one asking every
// port one at a time would give. np is the side the NetworkPolicies give on every port.
func walkPortSet(
	snap Snapshot, dir Direction, self, other, dst PodGroup, np SideVerdict, candidates []clusterCandidate,
) SideVerdict {
	side := SideVerdict{Direction: dir, Selecting: np.Selecting, ClusterSelecting: np.ClusterSelecting}
	var allowed PortSet
	unknown, open := false, true
	// ponytail: every piece runs the whole walk, NetworkPolicies included, so a side costs one
	// walk per piece (about ten times a side without ClusterNetworkPolicy on the large benchmark
	// snapshot). Evaluate the NetworkPolicy layer once as a port set if many policy ports make it slow.
	for _, piece := range portPieces(portEdges(snap, dir, dst, np.Selecting, candidates)) {
		port := Port{Number: piece.from, Protocol: piece.protocol}
		got := walkLayers(snap, dir, self, other, dst, &port)
		set := PortRangeSet(piece.protocol, piece.from, piece.to)
		switch got.State {
		case SideAllowed, SideNotIsolated:
			allowed = allowed.Union(set)
		case SideUnknown:
			unknown = true
		case SideBlocked, SideOutsideCluster:
		}
		open = open && got.State == SideNotIsolated
		// The side names the last layer any port reached, so that no policy a port went through
		// reads as not consulted.
		if layerRank(got.Layer) > layerRank(side.Layer) {
			side.Layer = got.Layer
		}
		side.Allowing = appendNew(side.Allowing, got.Allowing...)
		side.Denying = appendNew(side.Denying, got.Denying...)
		side.Passed = appendNew(side.Passed, got.Passed...)
		for _, m := range got.Missing {
			if !slices.Contains(side.Missing, m) {
				side.Missing = append(side.Missing, m)
			}
		}
		for _, w := range got.Warnings {
			if !slices.Contains(side.Warnings, w) {
				side.Warnings = append(side.Warnings, w)
			}
		}
	}
	// As for NetworkPolicies alone, ports that could not be decided might be allowed, so the side
	// is unknown and Ports is what is known to be allowed.
	switch {
	case unknown:
		side.State, side.Layer, side.Ports = SideUnknown, "", allowed
	case open:
		side.State = SideNotIsolated
	case allowed.IsEmpty():
		side.State = SideBlocked
	default:
		side.State, side.Ports = SideAllowed, allowed
	}

	return side
}

// portPiece is a range of ports of one protocol that no rule splits.
type portPiece struct {
	protocol corev1.Protocol
	from, to int32
}

// portPieces cuts the ports of every protocol at its edges, the sorted first ports of the pieces.
func portPieces(edges map[corev1.Protocol][]int32) []portPiece {
	var pieces []portPiece
	for _, protocol := range protocols() {
		starts := edges[protocol]
		for i, from := range starts {
			to := maxPort
			if i+1 < len(starts) {
				to = starts[i+1] - 1
			}
			pieces = append(pieces, portPiece{protocol: protocol, from: from, to: to})
		}
	}

	return pieces
}

// portEdges returns, per protocol and sorted, every port where a piece of portPieces begins, so
// that no rule the side can meet splits a piece: the first port, and the first port of and the
// one after every range of sideRanges. A range of a protocol varco does not know, or of ports the
// API server would reject, cuts nothing: no query port can fall there.
func portEdges(
	snap Snapshot, dir Direction, dst PodGroup, selecting []string, candidates []clusterCandidate,
) map[corev1.Protocol][]int32 {
	ranges := sideRanges(snap, dir, dst, selecting, candidates)
	edges := make(map[corev1.Protocol][]int32, len(protocols()))
	for _, protocol := range protocols() {
		starts := map[int32]bool{minPort: true}
		for _, r := range ranges {
			if r.protocol != protocol || r.from > maxPort || r.to < minPort || r.from > r.to {
				continue
			}
			starts[max(r.from, minPort)] = true
			if r.to < maxPort {
				starts[r.to+1] = true
			}
		}
		edges[protocol] = slices.Sorted(maps.Keys(starts))
	}

	return edges
}

// sideRanges returns the port ranges the side can meet: those of the rules for dir of the
// NetworkPolicies in selecting and of the ClusterNetworkPolicy candidates, and the destination's
// container ports, which named ports resolve to. Rules the side never meets are left out, as every
// piece costs a walk.
func sideRanges(
	snap Snapshot, dir Direction, dst PodGroup, selecting []string, candidates []clusterCandidate,
) []portPiece {
	var ranges []portPiece
	for _, p := range dst.Ports {
		ranges = append(ranges, portPiece{cmp.Or(p.Protocol, corev1.ProtocolTCP), p.ContainerPort, p.ContainerPort})
	}
	for i := range snap.Policies {
		if slices.Contains(selecting, snap.policyRef(i, snap.Policies[i])) {
			ranges = append(ranges, networkPolicyRanges(&snap.Policies[i], dir)...)
		}
	}
	for _, c := range candidates {
		for _, rule := range clusterRules(c.policy, dir) {
			for _, e := range rule.protocols {
				if protocol, from, to, ok := protocolRange(e); ok {
					ranges = append(ranges, portPiece{protocol, from, to})
				}
			}
		}
	}

	return ranges
}

// networkPolicyRanges returns the numbered port ranges of the rules of p for dir. API reference:
// a port without protocol is TCP; a named port resolves to a container port of the destination.
func networkPolicyRanges(p *networkingv1.NetworkPolicy, dir Direction) []portPiece {
	var ranges []portPiece
	for _, e := range networkPolicyPorts(p, dir) {
		if e.Port == nil || e.Port.Type != intstr.Int {
			continue
		}
		r := portPiece{corev1.ProtocolTCP, e.Port.IntVal, e.Port.IntVal}
		if e.Protocol != nil && *e.Protocol != "" {
			r.protocol = *e.Protocol
		}
		if e.EndPort != nil {
			r.to = *e.EndPort
		}
		ranges = append(ranges, r)
	}

	return ranges
}

// networkPolicyPorts returns the port entries of the rules of p for dir.
func networkPolicyPorts(p *networkingv1.NetworkPolicy, dir Direction) []networkingv1.NetworkPolicyPort {
	var entries []networkingv1.NetworkPolicyPort
	if dir == DirectionIngress {
		for _, r := range p.Spec.Ingress {
			entries = append(entries, r.Ports...)
		}

		return entries
	}
	for _, r := range p.Spec.Egress {
		entries = append(entries, r.Ports...)
	}

	return entries
}

// layerRank orders the layers as they are walked; the empty layer of an undecided side comes
// first.
func layerRank(l Layer) int {
	return slices.Index([]Layer{"", LayerAdmin, LayerNetworkPolicy, LayerBaseline, LayerDefault}, l)
}

// appendNew appends the rule references refs does not hold yet.
func appendNew(refs []RuleRef, more ...RuleRef) []RuleRef {
	for _, r := range more {
		known := func(o RuleRef) bool { return compareRuleRefs(o, r) == 0 && o.Layer == r.Layer }
		if !slices.ContainsFunc(refs, known) {
			refs = append(refs, r)
		}
	}

	return refs
}

// clusterCandidate is a ClusterNetworkPolicy that may apply to a side.
type clusterCandidate struct {
	policy *npav1beta1.ClusterNetworkPolicy
	layer  Layer
	// subject is unknown when varco cannot tell whether the subject selects the group.
	subject outcome
	missing []Missing
	// upfront is set when varco cannot tell where the policy stands in the walk.
	upfront []Missing
}

// clusterPoliciesFor returns the Admin and Baseline ClusterNetworkPolicies whose subject may
// select self and that have rules for dir, each in evaluation order: increasing priority, then
// name, so that the order is stable. A policy of a tier varco does not know is an Admin
// candidate with upfront set, since it could decide before everything else.
func (s Snapshot) clusterPoliciesFor(dir Direction, self PodGroup) ([]clusterCandidate, []clusterCandidate) {
	var admin, baseline []clusterCandidate
	for i := range s.ClusterPolicies {
		p := &s.ClusterPolicies[i]
		// A field varco does not know inside a rule list concerns that direction only; anywhere
		// else it may change the subject, the rules or the policy's place in the walk.
		field, unsupported := s.unsupportedClusterField(p.Name)
		rulesOnly := strings.HasPrefix(field, "spec.ingress[") || strings.HasPrefix(field, "spec.egress[")
		ownDirection := strings.HasPrefix(field, "spec."+strings.ToLower(string(dir))+"[")
		everywhere := unsupported && !rulesOnly
		hasRules := (dir == DirectionIngress && len(p.Spec.Ingress) > 0) ||
			(dir == DirectionEgress && len(p.Spec.Egress) > 0)
		if !hasRules && !everywhere && (!unsupported || !ownDirection) {
			continue
		}
		result, missing := clusterSubjectSelects(s, p, self)
		if result == noMatch && !everywhere {
			continue
		}
		c := clusterCandidate{policy: p, layer: LayerAdmin, subject: result, missing: missing}
		if everywhere {
			c.upfront = []Missing{refField(p.Name, field)}
		}
		switch p.Spec.Tier {
		case npav1beta1.BaselineTier:
			c.layer = LayerBaseline
			baseline = append(baseline, c)
		case npav1beta1.AdminTier:
			admin = append(admin, c)
		default:
			c.layer = ""
			c.upfront = []Missing{refField(p.Name, "spec.tier")}
			admin = append(admin, c)
		}
	}
	order := func(a, b clusterCandidate) int {
		return cmp.Or(
			cmp.Compare(a.policy.Spec.Priority, b.policy.Spec.Priority),
			cmp.Compare(a.policy.Name, b.policy.Name),
		)
	}
	slices.SortFunc(admin, order)
	slices.SortFunc(baseline, order)

	return admin, baseline
}

// walkTier evaluates the candidates of one tier for a connection and records the result in side.
// It returns whether the tier decided the side, which includes deciding that it is unknown, and
// the Pass rules that ended the tier.
func walkTier(
	snap Snapshot, layer Layer, candidates []clusterCandidate, dir Direction, other, dst PodGroup, port Port,
	side *SideVerdict,
) (bool, []RuleRef) {
	// The types, Priority: policies are evaluated by increasing priority; two policies of the
	// same tier and priority may be applied in any order, so they are evaluated as one group.
	for start := 0; start < len(candidates); {
		end := start + 1
		for end < len(candidates) && candidates[end].policy.Spec.Priority == candidates[start].policy.Spec.Priority {
			end++
		}
		group := candidates[start:end]
		start = end

		matched, missing := matchGroup(snap, group, layer, dir, other, dst, port, side)
		var accepts, denies, passes bool
		for _, r := range matched {
			accepts = accepts || r.Action == npav1beta1.ClusterNetworkPolicyRuleActionAccept
			denies = denies || r.Action == npav1beta1.ClusterNetworkPolicyRuleActionDeny
			passes = passes || r.Action == npav1beta1.ClusterNetworkPolicyRuleActionPass
		}
		switch {
		case len(missing) > 0:
			// A rule that could not be evaluated may or may not match, and the walk cannot
			// continue past it without knowing.
			side.State, side.Layer = SideUnknown, ""
			side.Missing = missing

			return true, nil
		case (accepts && denies) || (accepts && passes) || (denies && passes):
			// The types: with the same priority the implementation may apply either action, so
			// the result depends on the network plugin.
			side.State, side.Layer = SideUnknown, ""
			side.Missing = nil
			var names []string
			for _, r := range matched {
				side.Missing = append(side.Missing, refField(r.Policy, "spec.priority"))
				names = append(names, r.Policy)
			}
			side.Warnings = append(side.Warnings, fmt.Sprintf(
				"ClusterNetworkPolicies %s have the same tier and priority and act differently on this traffic;"+
					" which one applies depends on the network plugin", strings.Join(names, ", ")))

			return true, nil
		case accepts:
			// The types, Accept: no further rules of this direction are processed.
			side.State, side.Layer, side.Allowing, side.Missing = SideAllowed, layer, matched, nil

			return true, nil
		case denies:
			// The types, Deny: the traffic is dropped and no further rules are processed.
			side.State, side.Layer, side.Allowing, side.Denying, side.Missing = SideBlocked, layer, nil, matched, nil

			return true, nil
		case passes:
			// The types, Pass: the rest of the tier is skipped and the next layer decides.
			side.Passed = append(side.Passed, matched...)

			return false, matched
		}
	}

	return false, nil
}

// matchGroup returns the first matching rule of each policy of a priority group, and what kept
// the rules of any of them from being evaluated. Warnings go to side.
func matchGroup(
	snap Snapshot, group []clusterCandidate, layer Layer, dir Direction, other, dst PodGroup, port Port,
	side *SideVerdict,
) ([]RuleRef, []Missing) {
	var (
		matched []RuleRef
		missing []Missing
	)
	for _, c := range group {
		ref, result, m, warnings := firstMatchingRule(snap, c, layer, dir, other, dst, port)
		side.Warnings = append(side.Warnings, warnings...)
		switch result {
		case match:
			matched = append(matched, ref)
		case unknown:
			missing = append(missing, m...)
		case noMatch:
		}
	}

	return matched, missing
}

// firstMatchingRule returns the first rule of the candidate's policy that matches the connection,
// as rules apply in the order written. A rule that cannot be evaluated before any match makes the
// policy unknown, since it might be the one that applies.
func firstMatchingRule(
	snap Snapshot, c clusterCandidate, layer Layer, dir Direction, other, dst PodGroup, port Port,
) (RuleRef, outcome, []Missing, []string) {
	p := c.policy
	if c.subject == unknown {
		return RuleRef{}, unknown, c.missing, nil
	}
	if field, ok := snap.unsupportedClusterField(p.Name); ok {
		return RuleRef{}, unknown, []Missing{refField(p.Name, field)}, nil
	}
	var warnings []string
	for i, r := range clusterRules(p, dir) {
		m := matchClusterRule(snap, p.Name, r, other, dst, port)
		warnings = append(warnings, m.warnings...)
		switch m.result {
		case match:
			return RuleRef{
				Layer: layer, Policy: p.Name, Direction: dir, Rule: i, Action: m.action, RuleName: r.name,
				Peer: m.peer, Port: m.port,
			}, match, nil, warnings
		case unknown:
			return RuleRef{}, unknown, m.missing, warnings
		case noMatch:
		}
	}

	return RuleRef{}, noMatch, nil, warnings
}

// clusterMissing returns what keeps every side from being certain: a forbidden list of
// ClusterNetworkPolicies or of the earlier admin policies, and the earlier admin policies found.
func (s Snapshot) clusterMissing() []Missing {
	var missing []Missing
	for _, kind := range []string{kindClusterNetworkPolicy, kindAdminNetworkPolicy, kindBaselineAdminNetworkPolicy} {
		if s.hasGap("", kind) {
			missing = append(missing, Missing{Kind: kind})
		}
	}
	for _, ref := range s.LegacyAdminPolicies {
		kind, name, _ := strings.Cut(ref, "/")
		missing = append(missing, Missing{Kind: kind, Name: name})
	}

	return missing
}

// unsupportedClusterField returns the unknown field of the ClusterNetworkPolicy called name when
// it is listed in Unsupported.
func (s Snapshot) unsupportedClusterField(name string) (string, bool) {
	for _, u := range s.Unsupported {
		if u.Namespace == "" && u.Name == name {
			return u.Field, true
		}
	}

	return "", false
}
