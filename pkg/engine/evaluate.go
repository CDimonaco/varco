package engine

import (
	"cmp"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
)

// Errors returned by [Evaluate] for questions that cannot be asked. A question that can be asked
// but not answered is not an error: it gives a verdict with [ResultUndetermined].
var (
	// ErrTargetNotFound means the source or destination is not in the snapshot.
	ErrTargetNotFound = errors.New("target not found")
	// ErrInvalidQuery means the query itself is not valid, for example a Service as source.
	ErrInvalidQuery = errors.New("invalid query")
)

// EnforcementNote is part of every verdict's warnings: the engine reads declared policies, and
// only the network plugin decides what is actually filtered.
const EnforcementNote = "verdicts reflect declared NetworkPolicies; enforcement depends on the cluster network plugin"

// Evaluate answers q on snap: whether the source can open a connection to the destination on
// the query port, or on which ports when the query has none, for every pair of source and
// destination pod groups, with both sides of each pair explained.
func Evaluate(snap Snapshot, q Query) (Verdict, error) {
	if err := validate(q); err != nil {
		return Verdict{}, err
	}
	verdict := Verdict{Context: snap.Context, Query: q}
	blocks := ipBlockRanges(snap)
	snap.selectors = compileSelectors(snap)

	// Without a query port the resolved per-group ports are unused: only a Service translates
	// them, and a Service needs a port (validate).
	var port Port
	if q.Port != nil {
		port = *q.Port
	}
	src, err := resolve(snap, q.Source, port, grouping{prefix: "source:", blocks: blocks})
	if err != nil {
		return Verdict{}, err
	}
	dst, err := resolve(snap, q.Destination, port, grouping{prefix: "destination:", blocks: blocks})
	if err != nil {
		return Verdict{}, err
	}
	verdict.Excluded = slices.Concat(src.excluded, dst.excluded)
	verdict.Warnings = slices.Concat(src.warnings, dst.warnings)
	verdict.PodPort = dst.podPort
	if q.Destination.Kind != KindService {
		verdict.PodPort = nil
	}

	sortGroups(src.groups)
	sortGroups(dst.groups)
	verdict.Groups = slices.Concat(src.groups, dst.groups)

	reason := cmp.Or(src.undetermined, dst.undetermined)
	if reason == "" {
		verdict.Pairs = evaluatePairs(snap, src.groups, dst.groups, dst.ports, q.Port != nil)
		reason = incompleteClusterPolicies(snap, verdict.Pairs)
	}

	// Normalize first: the summary reads the sorted lists, so it is as stable as the rest.
	normalize(&verdict)
	verdict.Result = aggregate(verdict.Pairs)
	verdict.Summary = summarize(verdict, dst.groups, reason)

	return verdict, nil
}

func validate(q Query) error {
	switch {
	case q.Source.Kind == KindExternal && q.Destination.Kind == KindExternal:
		return fmt.Errorf("%w: source and destination cannot both be external", ErrInvalidQuery)
	case q.Source.Kind == KindService:
		return fmt.Errorf("%w: a Service can only be a destination", ErrInvalidQuery)
	// Spec, edge cases: a Service destination needs a port, the Service port to translate.
	case q.Port == nil && q.Destination.Kind == KindService:
		return fmt.Errorf("%w: a Service destination needs a port", ErrInvalidQuery)
	case q.Port == nil:
		return nil
	case !slices.Contains(protocols(), q.Port.Protocol):
		return fmt.Errorf("%w: protocol %q is not TCP, UDP or SCTP", ErrInvalidQuery, q.Port.Protocol)
	case q.Port.Number < minPort || q.Port.Number > maxPort:
		return fmt.Errorf("%w: port %d is outside 1-65535", ErrInvalidQuery, q.Port.Number)
	default:
		return nil
	}
}

// evaluatePairs evaluates every source group against every destination group, in source then
// destination order. Pairs are independent, so they are spread over the available CPUs: a large
// question has hundreds of thousands of them. Each result goes to its own index and
// the shared state, the snapshot and its compiled selectors, is only read, so the verdict is the
// same on every run.
func evaluatePairs(snap Snapshot, src, dst []PodGroup, ports map[string]Port, withPort bool) []PairVerdict {
	pairs := make([]PairVerdict, len(src)*len(dst))
	rows := make(chan int)
	var wg sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), len(src)) {
		wg.Go(func() {
			// Each goroutine keeps its own memo of named port resolutions, so nothing written is
			// shared.
			snap := snap
			snap.namedPorts = map[namedPortsKey]rulePortSet{}
			for i := range rows {
				for j, d := range dst {
					var port *Port
					if withPort {
						p := ports[d.ID]
						port = &p
					}
					pairs[i*len(dst)+j] = evaluatePair(snap, src[i], d, port)
				}
			}
		})
	}
	for i := range src {
		rows <- i
	}
	close(rows)
	wg.Wait()

	return pairs
}

// evaluatePair evaluates one source group against one destination group, on port or, when port
// is nil, on every port. Docs: a connection is allowed only when the source's egress and the
// destination's ingress both allow it, each decided by the policies of its own namespace.
func evaluatePair(snap Snapshot, src, dst PodGroup, port *Port) PairVerdict {
	pair := PairVerdict{
		Source:      src.ID,
		Destination: dst.ID,
		Egress:      evaluateSide(snap, DirectionEgress, src, dst, dst, port),
		Ingress:     evaluateSide(snap, DirectionIngress, dst, src, dst, port),
	}
	if port == nil {
		// A side no policy isolates, or outside the cluster, allows every port; the pair can use
		// the ports both sides allow.
		for _, side := range []*SideVerdict{&pair.Egress, &pair.Ingress} {
			if side.State == SideNotIsolated || side.State == SideOutsideCluster {
				side.Ports = AllPorts()
			}
		}
		pair.Ports = pair.Egress.Ports.Intersect(pair.Ingress.Ports)
	}

	// A pod can always reach itself. Docs: pods cannot block localhost. The
	// upstream conformance suite leaves traffic to the pod's own IP undefined, hence the warning.
	if samePod(src, dst) {
		pair.SelfTraffic = true
		pair.Result = ResultReachable
		if port == nil {
			pair.Ports = AllPorts()
		}
		pair.Ingress.Warnings = append(pair.Ingress.Warnings, fmt.Sprintf(
			"%s talks to itself: only traffic over localhost is guaranteed, "+
				"traffic to its own IP depends on the network plugin",
			dst.Pods[0].Name))

		return pair
	}

	egress, ingress := pair.Egress.State, pair.Ingress.State
	switch {
	// A known block decides, even when the other side is unknown.
	case egress == SideBlocked || ingress == SideBlocked:
		pair.Result = ResultNotReachable
	case egress == SideUnknown || ingress == SideUnknown:
		pair.Result = ResultUndetermined
	// Data model, result rules: each side allows some port, but none of them in common.
	case port == nil && pair.Ports.IsEmpty():
		pair.Result = ResultNotReachable
	default:
		pair.Result = ResultReachable
	}

	return pair
}

func samePod(a, b PodGroup) bool {
	return a.Origin == OriginRunning && b.Origin == OriginRunning && len(a.Pods) == 1 && len(b.Pods) == 1 &&
		a.Namespace == b.Namespace && a.Pods[0].Name == b.Pods[0].Name
}

// aggregate gives the verdict's result from its pairs.
// No pair at all, because every pod was excluded or the pods could not be read, is undetermined.
func aggregate(pairs []PairVerdict) Result {
	if len(pairs) == 0 {
		return ResultUndetermined
	}
	var reachable, notReachable int
	for _, p := range pairs {
		switch p.Result {
		case ResultUndetermined:
			return ResultUndetermined
		case ResultReachable:
			reachable++
		case ResultNotReachable, ResultPartial:
			notReachable++
		}
	}
	switch {
	case notReachable == 0:
		return ResultReachable
	case reachable == 0:
		return ResultNotReachable
	default:
		return ResultPartial
	}
}

// incompleteClusterPolicies makes every pair undetermined when the snapshot misses cluster
// policies (a forbidden list) or holds earlier admin policies varco does not evaluate: either can
// override any NetworkPolicy decision. It returns the reason for the summary, with what the
// layers varco did evaluate say, and "" when nothing is missing.
func incompleteClusterPolicies(snap Snapshot, pairs []PairVerdict) string {
	missing := snap.clusterMissing()
	if len(missing) == 0 {
		return ""
	}
	alone := aggregate(pairs)
	for i := range pairs {
		// A pod reaches itself over localhost whatever the policies say.
		if !pairs[i].SelfTraffic {
			pairs[i].Result = ResultUndetermined
		}
	}
	reason := describeMissing(missing[0])
	switch alone {
	case ResultReachable:
		return reason + "; the policies varco evaluated allow it"
	case ResultNotReachable:
		return reason + "; the policies varco evaluated block it"
	case ResultPartial:
		return reason + "; the policies varco evaluated allow it for some pods only"
	case ResultUndetermined:
	}

	return reason
}

// summarize writes the verdict's one-sentence summary.
func summarize(v Verdict, dstGroups []PodGroup, reason string) string {
	src, dst := targetName(v.Query.Source), targetName(v.Query.Destination)
	on, onAny := portPhrases(v)

	switch v.Result {
	case ResultReachable:
		return fmt.Sprintf("%s can reach %s %s", src, dst, on)
	case ResultNotReachable:
		for _, p := range v.Pairs {
			if p.Result != ResultNotReachable {
				continue
			}
			side, blocked := blockingSide(p)
			if !blocked {
				return fmt.Sprintf("%s cannot reach %s %s: egress and ingress allow no port in common", src, dst, onAny)
			}

			if len(side.Denying) > 0 {
				return fmt.Sprintf("%s cannot reach %s %s: %s denied by %s", src, dst, onAny,
					strings.ToLower(string(side.Direction)), deniedBy(side))
			}

			return fmt.Sprintf("%s cannot reach %s %s: %s blocked by %s",
				src, dst, onAny, strings.ToLower(string(side.Direction)), strings.Join(side.Selecting, ", "))
		}
	case ResultPartial:
		reachable, total := reachableDestinationPods(v.Pairs, dstGroups)

		return fmt.Sprintf("%s can reach %d of %d destination pods of %s %s", src, reachable, total, dst, on)
	case ResultUndetermined:
	}

	return fmt.Sprintf("%s to %s %s is undetermined: %s", src, dst, onAny, undeterminedReason(v, reason))
}

// deniedBy names the policies that denied a blocked side, each with its own tier: without a port,
// different ports of one side may be denied by different tiers, and the ports left blocked by the
// NetworkPolicies.
func deniedBy(side SideVerdict) string {
	var names []string
	for _, r := range side.Denying {
		name := strings.ToLower(string(r.Layer)) + " policy " + r.Policy
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	blocked := ""
	if side.Layer == LayerNetworkPolicy && len(side.Selecting) > 0 {
		blocked = " and blocked by " + strings.Join(side.Selecting, ", ")
	}

	return strings.Join(names, ", ") + blocked
}

// onAnyPort is the summary's port phrase for a statement about every port of a query without port.
const onAnyPort = "on any port"

// portPhrases names the port of the question in a summary: once for what can be reached, once for
// a statement about every port. Without a query port they are the ports every reachable pair can
// use, and "any port".
func portPhrases(v Verdict) (string, string) {
	if v.Query.Port != nil {
		on := fmt.Sprintf("on %d/%s", v.Query.Port.Number, v.Query.Port.Protocol)

		return on, on
	}
	// Reachable pairs either share one set, named in full, or differ, and then no single set
	// describes them: the per-pair sets are in the verdict.
	var common *PortSet
	for _, p := range v.Pairs {
		if p.Result != ResultReachable {
			continue
		}
		if common != nil && !common.Equal(p.Ports) {
			return "on ports that differ by destination pod group", onAnyPort
		}
		common = &p.Ports
	}
	if common == nil {
		return onAnyPort, onAnyPort
	}

	return "on " + common.String(), onAnyPort
}

// blockingSide returns the side that blocks p, egress first. Without a query port a pair can be
// not reachable with no blocked side, when both sides allow ports but none in common.
func blockingSide(p PairVerdict) (SideVerdict, bool) {
	switch {
	case p.Egress.State == SideBlocked:
		return p.Egress, true
	case p.Ingress.State == SideBlocked:
		return p.Ingress, true
	default:
		return SideVerdict{}, false
	}
}

// reachableDestinationPods counts the destination pods every source group can reach.
func reachableDestinationPods(pairs []PairVerdict, dstGroups []PodGroup) (int, int) {
	var reachable, total int
	for _, g := range dstGroups {
		total += len(g.Pods)
		ok := true
		for _, p := range pairs {
			if p.Destination == g.ID && p.Result != ResultReachable {
				ok = false
			}
		}
		if ok {
			reachable += len(g.Pods)
		}
	}

	return reachable, total
}

func undeterminedReason(v Verdict, reason string) string {
	if reason != "" {
		return reason
	}
	for _, p := range v.Pairs {
		for _, side := range []SideVerdict{p.Egress, p.Ingress} {
			if side.State == SideUnknown && len(side.Missing) > 0 {
				return describeMissing(side.Missing[0])
			}
		}
	}
	if len(v.Pairs) == 0 {
		return "no pod left to evaluate after exclusions"
	}

	return "a side could not be decided"
}

func describeMissing(m Missing) string {
	switch {
	case m.Namespace == "" && m.Name == "" && m.Kind != kindNamespace:
		return fmt.Sprintf("the %s objects could not be read", m.Kind)
	case m.Kind == kindAdminNetworkPolicy || m.Kind == kindBaselineAdminNetworkPolicy:
		return fmt.Sprintf("%s %s uses the earlier policy.networking.k8s.io/v1alpha1 API, which this release does not"+
			" evaluate", m.Kind, m.Name)
	case m.Kind == kindClusterNetworkPolicy && m.Field == "spec.priority":
		return fmt.Sprintf("ClusterNetworkPolicy %s shares its tier and priority with a policy that acts differently"+
			" on this traffic", m.Name)
	case m.Kind == kindClusterNetworkPolicy:
		return fmt.Sprintf("ClusterNetworkPolicy %s uses %s, which this release cannot evaluate", m.Name, m.Field)
	case m.Field != "":
		return fmt.Sprintf("%s %s/%s uses %s, which this release cannot evaluate", m.Kind, m.Namespace, m.Name, m.Field)
	case m.Kind == kindNamespace:
		return fmt.Sprintf("the labels of namespace %s could not be read", m.Name)
	default:
		return fmt.Sprintf("the %s objects in namespace %s could not be read", m.Kind, m.Namespace)
	}
}

func targetName(t Target) string {
	if t.Kind == KindExternal {
		return prefixString(t.CIDR)
	}

	return t.Name
}

// Ordering: the same input always gives the same verdict, whatever order the
// snapshot lists its objects in.

func sortGroups(groups []PodGroup) {
	slices.SortFunc(groups, compareGroups)
}

func compareGroups(a, b PodGroup) int {
	return cmp.Or(
		cmp.Compare(a.Namespace, b.Namespace),
		cmp.Compare(labelString(a.Labels), labelString(b.Labels)),
		cmp.Compare(a.ID, b.ID),
	)
}

func normalize(v *Verdict) {
	for i := range v.Pairs {
		normalizeSide(&v.Pairs[i].Egress)
		normalizeSide(&v.Pairs[i].Ingress)
		v.Warnings = append(v.Warnings, v.Pairs[i].Egress.Warnings...)
		v.Warnings = append(v.Warnings, v.Pairs[i].Ingress.Warnings...)
	}
	v.Warnings = append(v.Warnings, EnforcementNote)
	slices.Sort(v.Warnings)
	v.Warnings = slices.Compact(v.Warnings)
	// The same pod excluded on both sides (a workload asked against itself) is listed once.
	slices.SortFunc(v.Excluded, func(a, b ExcludedPod) int {
		return cmp.Or(cmp.Compare(a.Pod, b.Pod), cmp.Compare(a.Reason, b.Reason))
	})
	v.Excluded = slices.Compact(v.Excluded)
}

func normalizeSide(s *SideVerdict) {
	slices.Sort(s.Selecting)
	s.Selecting = slices.Compact(s.Selecting)
	slices.SortFunc(s.Allowing, compareRuleRefs)
	slices.SortFunc(s.Denying, compareRuleRefs)
	slices.SortFunc(s.Missing, func(a, b Missing) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Kind, b.Kind),
			cmp.Compare(a.Name, b.Name), cmp.Compare(a.Field, b.Field))
	})
	s.Missing = slices.Compact(s.Missing)
	slices.Sort(s.Warnings)
	s.Warnings = slices.Compact(s.Warnings)
}

func compareRuleRefs(a, b RuleRef) int {
	return cmp.Or(
		cmp.Compare(a.Policy, b.Policy),
		cmp.Compare(a.Direction, b.Direction),
		cmp.Compare(a.Rule, b.Rule),
		compareIndex(a.Peer, b.Peer),
		compareIndex(a.Port, b.Port),
	)
}

// compareIndex orders a nil index (empty list) before any index.
func compareIndex(a, b *int) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	default:
		return cmp.Compare(*a, *b)
	}
}
