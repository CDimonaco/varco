package engine

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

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
		// ponytail: port sets through the cluster tiers are not computed yet, so a side a
		// ClusterNetworkPolicy may decide is unknown rather than wrong.
		first := side.ClusterSelecting[0].Name
		side.State, side.Layer, side.Ports = SideUnknown, "", PortSet{}
		side.Missing = append(side.Missing, Missing{Kind: kindClusterNetworkPolicy, Name: first})
		side.Warnings = append(side.Warnings, fmt.Sprintf(
			"ClusterNetworkPolicy %s applies to %s; ask with a port to evaluate it", first, self.ID))

		return side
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
