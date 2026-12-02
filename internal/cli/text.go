package cli

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/CDimonaco/varco/pkg/engine"
)

// The cluster-scoped policy kinds an engine.Missing entry can name.
const (
	kindClusterNetworkPolicy       = "ClusterNetworkPolicy"
	kindAdminNetworkPolicy         = "AdminNetworkPolicy"
	kindBaselineAdminNetworkPolicy = "BaselineAdminNetworkPolicy"
)

// writeText prints a verdict for people (docs/cli.md, Text output). The sections and their
// order are fixed; the wording inside them may change, which is why scripts use -o json.
func writeText(w io.Writer, v engine.Verdict) error {
	var b strings.Builder
	writeHeader(&b, v)
	writeVerdict(&b, v)
	fmt.Fprintf(&b, "Note: %s\n", engine.EnforcementNote)
	_, err := io.WriteString(w, b.String())

	return err
}

// writeComparisonText prints the verdicts before and after an overlay, then the pairs whose
// result or ports changed (docs/cli.md). The header shows the after query,
// whose verdict decides the exit code.
func writeComparisonText(w io.Writer, c engine.Comparison) error {
	var b strings.Builder
	writeHeader(&b, c.After)
	b.WriteString("Before\n\n")
	writeVerdict(&b, c.Before)
	b.WriteString("\nAfter\n\n")
	writeVerdict(&b, c.After)

	groups := map[string]engine.PodGroup{}
	for _, g := range slices.Concat(c.Before.Groups, c.After.Groups) {
		groups[g.ID] = g
	}
	b.WriteString("\n")
	if len(c.Changed) == 0 {
		b.WriteString("Changed: none\n")
	}
	for _, k := range c.Changed {
		fmt.Fprintf(&b, "Changed: %s -> %s\n", describeGroup(groups[k.Source]), describeGroup(groups[k.Destination]))
	}
	fmt.Fprintf(&b, "Note: %s\n", engine.EnforcementNote)
	_, err := io.WriteString(w, b.String())

	return err
}

// writeHeader prints the Context and Query lines.
func writeHeader(b *strings.Builder, v engine.Verdict) {
	fmt.Fprintf(b, "Context: %s (cluster %s)\n", v.Context.Name, v.Context.Cluster)
	fmt.Fprintf(b, "Query: %s -> %s on %s", describeTarget(v.Query.Source), describeTarget(v.Query.Destination),
		queryPort(v))
	if v.PodPort != nil && v.Query.Port != nil && *v.PodPort != *v.Query.Port {
		fmt.Fprintf(b, " (service), %s on the pods", describePort(*v.PodPort))
	}
	b.WriteString("\n\n")
}

// queryPort names the port of the question. Without --port the question is about every port,
// and each side names the ports it allows.
func queryPort(v engine.Verdict) string {
	if v.Query.Port == nil {
		return "any port"
	}

	return describePort(*v.Query.Port)
}

// writeVerdict prints a verdict from its result to its warnings.
func writeVerdict(b *strings.Builder, v engine.Verdict) {
	fmt.Fprintf(b, "Result: %s\n%s\n", resultLabel(v.Result), v.Summary)

	groups := map[string]engine.PodGroup{}
	for _, g := range v.Groups {
		groups[g.ID] = g
	}
	port := queryPort(v)
	if v.PodPort != nil {
		port = describePort(*v.PodPort)
	}
	for i, p := range v.Pairs {
		fmt.Fprintf(b, "\n[%d] %s -> %s\n", i+1, describeGroup(groups[p.Source]), describeGroup(groups[p.Destination]))
		switch {
		case p.SelfTraffic:
			fmt.Fprintf(b, "    %s: a pod reaching itself, whatever its policies say\n", resultLabel(p.Result))
		// docs/cli.md: without --port the result line is replaced by the allowed set.
		case v.Query.Port == nil && p.Result == engine.ResultReachable:
			fmt.Fprintf(b, "    Reachable on: %s\n", p.Ports)
			if !p.Ports.IsAll() {
				b.WriteString("    Blocked: every other port and protocol\n")
			}
		default:
			fmt.Fprintf(b, "    %s\n", resultLabel(p.Result))
		}
		writeSide(b, p.Egress, fmt.Sprintf("%s to %s", port, describeGroup(groups[p.Destination])))
		writeSide(b, p.Ingress, fmt.Sprintf("%s from %s", port, describeGroup(groups[p.Source])))
	}

	b.WriteString("\n")
	if len(v.Excluded) == 0 {
		b.WriteString("Excluded: none\n")
	}
	for _, e := range v.Excluded {
		fmt.Fprintf(b, "Excluded: %s (%s)\n", e.Pod, e.Reason)
	}
	for _, warning := range v.Warnings {
		if warning != engine.EnforcementNote {
			fmt.Fprintf(b, "Warning: %s\n", warning)
		}
	}
}

// writeSide prints one side of a pair. traffic names the connection as this side sees it, for
// example "8080/TCP from shop/frontend-1 [app=frontend]".
func writeSide(b *strings.Builder, s engine.SideVerdict, traffic string) {
	label := strings.ToLower(string(s.Direction)) + ":"
	switch s.State {
	case engine.SideNotIsolated:
		fmt.Fprintf(b, "    %-9s not isolated\n", label)
	case engine.SideOutsideCluster:
		fmt.Fprintf(b, "    %-9s outside the cluster\n", label)
	case engine.SideAllowed:
		writeAllowed(b, s, label)
	case engine.SideBlocked:
		writeBlocked(b, s, label, traffic)
	case engine.SideUnknown:
		fmt.Fprintf(b, "    %-9s undetermined\n", label)
	}
	for _, r := range s.Passed {
		fmt.Fprintf(b, "    %-9s passed by %s\n", "", describeRule(r))
	}
	// A NetworkPolicy blocking the side is named on the blocked line already. A policy whose layer
	// comes after the deciding one was not consulted.
	blockedByNetworkPolicies := s.State == engine.SideBlocked &&
		(len(s.Denying) == 0 || s.Layer == engine.LayerNetworkPolicy)
	if len(s.Selecting) > 0 && !blockedByNetworkPolicies {
		fmt.Fprintf(b, "    %-9s selected by %s%s\n", "", strings.Join(s.Selecting, ", "),
			notConsulted(engine.LayerNetworkPolicy, s.Layer))
	}
	if others := otherClusterPolicies(s); len(others) > 0 {
		fmt.Fprintf(b, "    %-9s selected by %s\n", "", strings.Join(others, ", "))
	}
	for _, m := range s.Missing {
		fmt.Fprintf(b, "    %-9s not evaluated: %s\n", "", describeMissing(m))
	}
}

// writeAllowed prints the line of an allowed side and, without --port, the rules that deny its
// other ports.
func writeAllowed(b *strings.Builder, s engine.SideVerdict, label string) {
	verb := "allowed"
	if s.Layer == engine.LayerAdmin || s.Layer == engine.LayerBaseline {
		verb = "accepted"
	}
	// Ports no rule decided are allowed by the Kubernetes default.
	by := describeRules(s.Allowing)
	if by == "" {
		by = "default"
	}
	// Without --port an allowed side also says which ports it allows.
	ports := ""
	if !s.Ports.IsEmpty() {
		ports = " on " + s.Ports.String()
	}
	fmt.Fprintf(b, "    %-9s %s by %s%s\n", label, verb, by, ports)
	if len(s.Denying) > 0 {
		fmt.Fprintf(b, "    %-9s denied by %s\n", "", describeRules(s.Denying))
	}
}

// writeBlocked prints the lines of a blocked side: the deny rules, and the NetworkPolicies that
// block the traffic, or without --port the ports the deny rules left.
func writeBlocked(b *strings.Builder, s engine.SideVerdict, label, traffic string) {
	if len(s.Denying) == 0 {
		fmt.Fprintf(b, "    %-9s blocked: no rule of %s allows %s\n", label, strings.Join(s.Selecting, ", "), traffic)

		return
	}
	fmt.Fprintf(b, "    %-9s denied by %s\n", label, describeRules(s.Denying))
	if s.Layer == engine.LayerNetworkPolicy && len(s.Selecting) > 0 {
		fmt.Fprintf(b, "    %-9s blocked: no rule of %s allows the other ports\n", "", strings.Join(s.Selecting, ", "))
	}
}

// describeRules renders rule references, comma separated.
func describeRules(rs []engine.RuleRef) string {
	refs := make([]string, 0, len(rs))
	for _, r := range rs {
		refs = append(refs, describeRule(r))
	}

	return strings.Join(refs, ", ")
}

// layerRank orders the layers as they are evaluated. An empty layer, an undecided side, ranks
// after every other, so nothing is marked as not consulted.
func layerRank(l engine.Layer) int {
	order := []engine.Layer{engine.LayerAdmin, engine.LayerNetworkPolicy, engine.LayerBaseline, engine.LayerDefault}
	if i := slices.Index(order, l); i >= 0 {
		return i
	}

	return len(order)
}

// notConsulted marks a policy of layer when the side was decided by an earlier layer.
func notConsulted(layer, decided engine.Layer) string {
	if layerRank(layer) > layerRank(decided) {
		return " (not consulted)"
	}

	return ""
}

// otherClusterPolicies names the ClusterNetworkPolicies that select the side but did not decide
// it or pass it on, so a reader sees every cluster policy that could matter once the deciding one
// changes.
func otherClusterPolicies(s engine.SideVerdict) []string {
	shown := map[string]bool{}
	for _, r := range slices.Concat(s.Allowing, s.Denying, s.Passed) {
		shown[r.Policy] = true
	}
	var out []string
	for _, c := range s.ClusterSelecting {
		if shown[c.Name] {
			continue
		}
		tier := "cluster"
		if c.Layer != "" {
			tier = strings.ToLower(string(c.Layer))
		}
		out = append(out, fmt.Sprintf("%s policy %s%s", tier, c.Name, notConsulted(c.Layer, s.Layer)))
	}

	return out
}

func describeRule(r engine.RuleRef) string {
	dir := strings.ToLower(string(r.Direction))
	// A ClusterNetworkPolicy rule is named by its tier, policy and position, and by its name when
	// it has one.
	if r.Layer == engine.LayerAdmin || r.Layer == engine.LayerBaseline {
		s := fmt.Sprintf("%s policy %s %s[%d]", strings.ToLower(string(r.Layer)), r.Policy, dir, r.Rule)
		if r.RuleName != "" {
			s += " (" + r.RuleName + ")"
		}

		return s
	}
	s := fmt.Sprintf("%s %s[%d]", r.Policy, dir, r.Rule)
	if r.Peer != nil {
		peers := "from"
		if r.Direction == engine.DirectionEgress {
			peers = "to"
		}
		s += fmt.Sprintf(".%s[%d]", peers, *r.Peer)
	}
	if r.Port != nil {
		s += fmt.Sprintf(".ports[%d]", *r.Port)
	}

	return s
}

func describeMissing(m engine.Missing) string {
	switch {
	case m.Namespace == "" && m.Name == "" && m.Kind != "Namespace":
		return m.Kind + " objects unreadable"
	case m.Kind == kindAdminNetworkPolicy || m.Kind == kindBaselineAdminNetworkPolicy:
		return fmt.Sprintf("%s %s of the earlier v1alpha1 API, which varco does not evaluate", m.Kind, m.Name)
	case m.Kind == kindClusterNetworkPolicy && m.Field == "spec.tier":
		return fmt.Sprintf("ClusterNetworkPolicy %s has a tier this release does not know", m.Name)
	case m.Kind == kindClusterNetworkPolicy && m.Field == "spec.subject":
		return fmt.Sprintf("ClusterNetworkPolicy %s has a subject this release cannot read", m.Name)
	case m.Kind == kindClusterNetworkPolicy && m.Field == "spec.priority":
		return fmt.Sprintf(
			"ClusterNetworkPolicy %s has the tier and priority of a policy that acts differently",
			m.Name,
		)
	case m.Kind == kindClusterNetworkPolicy:
		return fmt.Sprintf("ClusterNetworkPolicy %s uses %s", m.Name, m.Field)
	case m.Field != "":
		return fmt.Sprintf("%s/%s uses %s", m.Namespace, m.Name, m.Field)
	case m.Kind == "Namespace":
		return fmt.Sprintf("labels of namespace %s unreadable", m.Name)
	default:
		return fmt.Sprintf("%s objects in namespace %s unreadable", m.Kind, m.Namespace)
	}
}

// describeGroup renders a group as its namespace, pods and labels.
func describeGroup(g engine.PodGroup) string {
	if g.Origin == engine.OriginExternal {
		return "ip/" + addressString(g.CIDR)
	}
	names := make([]string, 0, len(g.Pods))
	for _, p := range g.Pods {
		names = append(names, p.Name)
	}
	origin := ""
	switch g.Origin {
	case engine.OriginNotDeployed:
		origin = " (not deployed)"
	case engine.OriginAfterRollout:
		origin = " (after rollout)"
	case engine.OriginRunning, engine.OriginExternal:
	}
	labels := make([]string, 0, len(g.Labels))
	for _, k := range slices.Sorted(maps.Keys(g.Labels)) {
		labels = append(labels, k+"="+g.Labels[k])
	}

	return fmt.Sprintf("%s/%s%s [%s]", g.Namespace, strings.Join(names, ","), origin, strings.Join(labels, ","))
}

func describePort(p engine.Port) string {
	return fmt.Sprintf("%d/%s", p.Number, p.Protocol)
}

func resultLabel(r engine.Result) string {
	switch r {
	case engine.ResultReachable:
		return "REACHABLE"
	case engine.ResultNotReachable:
		return "NOT REACHABLE"
	case engine.ResultPartial:
		return "PARTIAL"
	case engine.ResultUndetermined:
		return "UNDETERMINED"
	default:
		return string(r)
	}
}
