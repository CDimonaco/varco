package engine

import (
	"net/netip"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	npav1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"
)

// Snapshot is the cluster state a verdict is computed from: the objects of the source and
// destination namespaces, read at one point in time, or the result of applying an [Overlay].
//
// Callers fill it from any source (kubectl, client-go, test fixtures). Slices may be in any
// order; the engine sorts what it returns.
type Snapshot struct {
	// Context names where the objects were read from. It is copied into every [Verdict].
	Context Context
	// Namespaces holds the Namespace objects of the source and destination namespaces.
	Namespaces []corev1.Namespace
	// Policies holds the NetworkPolicies of those namespaces.
	Policies []networkingv1.NetworkPolicy
	// Workloads holds the objects named as source or destination, normalized to [Workload].
	Workloads []Workload
	// Services holds the Services named as destination.
	Services []corev1.Service
	// Pods holds the pods selected by the workloads and services above.
	Pods []corev1.Pod
	// Gaps lists the reads that were forbidden. A gap makes the sides that depend on it
	// [SideUnknown] instead of failing the evaluation.
	Gaps []Gap
	// Unsupported lists policies that carry a field this release does not evaluate. They still
	// count for isolation, but the sides they select are [SideUnknown].
	Unsupported []UnsupportedPolicy
	// ClusterPolicies holds every ClusterNetworkPolicy of the cluster. Objects read as
	// policy.networking.k8s.io/v1alpha2 have the same schema and are decoded into these types.
	// A forbidden list is a [Gap] with Kind "ClusterNetworkPolicy" and no namespace, and an
	// [UnsupportedPolicy] with no namespace names a ClusterNetworkPolicy.
	ClusterPolicies []npav1beta1.ClusterNetworkPolicy
	// LegacyAdminPolicies lists, as "kind/name", the AdminNetworkPolicy and
	// BaselineAdminNetworkPolicy objects of the earlier policy.networking.k8s.io/v1alpha1 API.
	// varco does not evaluate them, so they make every verdict undetermined.
	LegacyAdminPolicies []string

	// selectors caches compiled label selectors during one Evaluate call.
	selectors *selectorCache
	// namedPorts memoizes, for one goroutine of evaluatePairs, the ports a rule with named ports
	// allows on a destination group.
	namedPorts map[namedPortsKey]rulePortSet
}

// Context identifies the kubeconfig context and cluster a [Snapshot] was read from.
type Context struct {
	// Name is the kubeconfig context name.
	Name string
	// Cluster is the cluster name that context points to.
	Cluster string
	// Namespace is the context's default namespace, used for objects that name none.
	Namespace string
}

// Gap is a read that failed because the caller was not allowed to make it.
type Gap struct {
	// Namespace is empty for cluster-scoped reads, such as a Namespace object.
	Namespace string
	// Kind is the Kubernetes kind that could not be read, for example "NetworkPolicy".
	Kind string
	// Name is empty when the forbidden read was a list.
	Name string
}

// UnsupportedPolicy is a policy with a field this release does not know: a NetworkPolicy, or a
// ClusterNetworkPolicy when Namespace is empty.
type UnsupportedPolicy struct {
	Namespace string
	Name      string
	// Field is the path of the unknown field, for example "spec.ingress[0].from[0].newPeer".
	Field string
}

// Workload is a source or destination object reduced to what the evaluation needs: which pods
// it owns and what a pod built from it would look like.
type Workload struct {
	// Kind is a pod or a pod controller. [KindService] and [KindExternal] are never workloads:
	// Services go in [Snapshot.Services], and external targets have no object.
	Kind      TargetKind
	Namespace string
	Name      string
	// Selector selects the workload's pods. It is nil for a [KindPod].
	Selector *metav1.LabelSelector
	// Template is the pod template, used when the workload has no pods yet or comes from an
	// overlay. For a [KindPod] it holds the pod's own labels and spec.
	Template corev1.PodTemplateSpec
	// Origin, when set, makes the workload resolve to one pod built from Template with this
	// origin, whatever pods exist. [ApplyOverlay] sets it on overlay workloads to
	// [OriginAfterRollout] or [OriginNotDeployed]; it is empty for workloads read from a cluster.
	Origin Origin
}

// Overlay is a set of unapplied changes evaluated on top of a [Snapshot], as given with -f,
// --without-policy and --without-cluster-policy. Within each slice, a later object replaces an
// earlier one with the same kind, namespace and name.
type Overlay struct {
	Namespaces []corev1.Namespace
	Policies   []networkingv1.NetworkPolicy
	Workloads  []Workload
	Services   []corev1.Service
	// Removed lists policies, as "namespace/name", left out of the evaluation.
	Removed []string
	// ClusterPolicies are ClusterNetworkPolicies to evaluate in place of the cluster's of the same
	// name, or in addition to them.
	ClusterPolicies []npav1beta1.ClusterNetworkPolicy
	// RemovedCluster lists ClusterNetworkPolicies, by name, left out of the evaluation.
	RemovedCluster []string
	// Unsupported lists the overlay policies that carry a field this release does not evaluate,
	// as [Snapshot.Unsupported] does for the cluster's. With duplicates in Policies or
	// ClusterPolicies it describes the one that wins, the last. An entry without namespace is a
	// ClusterNetworkPolicy's when ClusterPolicies has one of that name.
	Unsupported []UnsupportedPolicy
}

// TargetKind is the kind of object a [Target] or [Workload] refers to.
type TargetKind string

// The kinds of target varco resolves.
const (
	KindPod         TargetKind = "Pod"
	KindDeployment  TargetKind = "Deployment"
	KindStatefulSet TargetKind = "StatefulSet"
	KindDaemonSet   TargetKind = "DaemonSet"
	KindReplicaSet  TargetKind = "ReplicaSet"
	KindJob         TargetKind = "Job"
	KindService     TargetKind = "Service"
	// KindExternal is an address or CIDR outside the cluster.
	KindExternal TargetKind = "External"
)

// Target is one side of a [Query]: a Kubernetes object, or an external address range when Kind
// is [KindExternal].
type Target struct {
	Kind      TargetKind
	Namespace string
	Name      string
	// CIDR is set only for [KindExternal]. A single address is a /32 or /128 prefix.
	CIDR netip.Prefix
}

// prefixString renders a single-address prefix as the address alone, and any other prefix as
// a CIDR.
func prefixString(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}

	return p.String()
}

// Port is a port number with its protocol.
type Port struct {
	Number int32
	// Protocol must be set. The engine does not default it; the CLI defaults it to TCP.
	Protocol corev1.Protocol
}

// Query is the question the engine answers: can Source open a connection to Destination, on
// Port when it is set, or on which ports otherwise.
type Query struct {
	Source      Target
	Destination Target
	Port        *Port
}

// Origin says where the pods of a [PodGroup] come from.
type Origin string

// The possible origins of a pod group.
const (
	// OriginRunning groups pods that exist in the cluster.
	OriginRunning Origin = "Running"
	// OriginNotDeployed is a pod built from the template of a workload that has no pods.
	OriginNotDeployed Origin = "NotDeployed"
	// OriginAfterRollout is a pod built from the overlay template of a workload that exists.
	OriginAfterRollout Origin = "AfterRollout"
	// OriginExternal is an external address range; the group has no pods.
	OriginExternal Origin = "External"
)

// PodGroup is a set of pods of one target that necessarily get the same verdict: same namespace,
// labels and container ports, and matched by the same ipBlock peers.
type PodGroup struct {
	// ID identifies the group within one [Verdict]; pairs refer to groups by ID. It starts with
	// "source:" or "destination:", so the same pods asked about on both sides stay two groups.
	ID        string
	Namespace string
	// Labels are the labels every pod in the group carries.
	Labels map[string]string
	// Ports are the container ports every pod in the group exposes, used to resolve named ports.
	Ports  []corev1.ContainerPort
	Pods   []PodRef
	Origin Origin
	// CIDR is set only when Origin is [OriginExternal].
	CIDR netip.Prefix
}

// PodRef names one pod of a [PodGroup]. IPs holds the pod's addresses, two for a dual-stack pod,
// and is empty for pods built from a template.
type PodRef struct {
	Name string
	IPs  []netip.Addr
}

// ExclusionReason says why a pod was left out of the evaluation.
type ExclusionReason string

// The reasons a pod is excluded. NetworkPolicies do not apply to these pods.
const (
	ExcludedHostNetwork ExclusionReason = "HostNetwork"
	ExcludedNoIP        ExclusionReason = "NoIP"
	ExcludedTerminated  ExclusionReason = "Terminated"
)

// ExcludedPod is a pod left out of the evaluation, with the reason.
type ExcludedPod struct {
	// Pod is "namespace/name".
	Pod    string
	Reason ExclusionReason
}

// Layer is the policy layer that produced a decision. Evaluation runs the layers in order, as
// the Tier documentation of policy.networking.k8s.io/v1beta1 sets: [LayerAdmin],
// [LayerNetworkPolicy], [LayerBaseline], then [LayerDefault].
type Layer string

// The policy layers, in evaluation order.
const (
	// LayerAdmin is the Admin tier of ClusterNetworkPolicy.
	LayerAdmin Layer = "Admin"
	// LayerNetworkPolicy is the namespaced networking.k8s.io/v1 NetworkPolicy layer.
	LayerNetworkPolicy Layer = "NetworkPolicy"
	// LayerBaseline is the Baseline tier of ClusterNetworkPolicy.
	LayerBaseline Layer = "Baseline"
	// LayerDefault means no layer decided: Kubernetes allows the connection.
	LayerDefault Layer = "Default"
)

// Direction is the direction of traffic a policy rule applies to.
type Direction string

// The two directions of a NetworkPolicy.
const (
	DirectionIngress Direction = "Ingress"
	DirectionEgress  Direction = "Egress"
)

// RuleRef points to the part of a policy that allowed, denied or passed on a connection.
type RuleRef struct {
	Layer Layer
	// Policy is "namespace/name" for a NetworkPolicy and the name alone for a
	// ClusterNetworkPolicy, which is cluster-scoped.
	Policy    string
	Direction Direction
	// Rule is the index of the rule in the policy's ingress or egress list.
	Rule int
	// Action is the action of a ClusterNetworkPolicy rule, or the action it takes when it fails
	// closed. It is empty for a NetworkPolicy rule, whose only effect is to allow.
	Action npav1beta1.ClusterNetworkPolicyRuleAction
	// RuleName is the name of a ClusterNetworkPolicy rule, empty when the rule has none.
	RuleName string
	// Peer is the index of the matching peer, nil when the rule's peer list is empty or the rule
	// failed closed.
	Peer *int
	// Port is the index of the matching port entry, nil when the rule's port list is empty or
	// the query has no port.
	Port *int
}

// SideState is the result of evaluating one direction for one pod group.
type SideState string

// The possible states of a side.
const (
	// SideNotIsolated means no policy selects the group for this direction: everything is allowed.
	SideNotIsolated SideState = "NotIsolated"
	// SideAllowed means the group is isolated and at least one rule allows the connection.
	SideAllowed SideState = "Allowed"
	// SideBlocked means the group is isolated and no rule allows the connection.
	SideBlocked SideState = "Blocked"
	// SideUnknown means a forbidden read or an unsupported policy prevents a decision.
	SideUnknown SideState = "Unknown"
	// SideOutsideCluster means the side is an external address, which no NetworkPolicy governs.
	SideOutsideCluster SideState = "OutsideCluster"
)

// Missing names what made a side [SideUnknown]: a forbidden read, or an unsupported policy when
// Field is set.
type Missing struct {
	Namespace string
	Kind      string
	Name      string
	Field     string
}

// SideVerdict is the result for one direction of one pod group pair: egress for the source,
// ingress for the destination.
type SideVerdict struct {
	Direction Direction
	State     SideState
	// Selecting lists, as "namespace/name", the policies that select the group for Direction.
	Selecting []string
	// ClusterSelecting lists the ClusterNetworkPolicies whose subject selects the group and that
	// have rules for Direction, in evaluation order. A policy whose layer comes after Layer was
	// not consulted, and neither was a NetworkPolicy in Selecting when Layer is [LayerAdmin].
	ClusterSelecting []ClusterPolicyRef
	// Layer is the layer that decided the side: [LayerDefault] when none did, and empty when the
	// side is outside the cluster or could not be decided. Without a query port, each port may be
	// decided by another layer, and Layer is the last one any port reached.
	Layer Layer
	// Allowing lists the rules that allow the connection: for a query without a port, the rules
	// that allow any of Ports.
	Allowing []RuleRef
	// Denying lists the ClusterNetworkPolicy Deny rules that decided the side.
	Denying []RuleRef
	// Passed lists the Pass rules met before the deciding layer, in evaluation order.
	Passed []RuleRef
	// Ports is the set this side allows towards the other group, for a query without a port.
	Ports PortSet
	// Missing lists what made the side unknown.
	Missing []Missing
	// Warnings are notes that change how far the result can be trusted, such as an ipBlock
	// that matched a pod IP.
	Warnings []string
}

// Result is the outcome of a query, for one pod group pair or for the whole [Verdict].
type Result string

// The possible results. [ResultPartial] applies only to a whole [Verdict].
const (
	ResultReachable    Result = "Reachable"
	ResultNotReachable Result = "NotReachable"
	ResultPartial      Result = "Partial"
	ResultUndetermined Result = "Undetermined"
)

// PairVerdict is the result for one source group and one destination group.
type PairVerdict struct {
	// Source and Destination are [PodGroup] IDs.
	Source      string
	Destination string
	Result      Result
	// SelfTraffic is true when source and destination are the same pod, which is always
	// reachable.
	SelfTraffic bool
	Egress      SideVerdict
	Ingress     SideVerdict
	// Ports is the intersection of both sides' sets, for a query without a port.
	Ports PortSet
}

// Verdict is the engine's answer to a [Query].
type Verdict struct {
	Context Context
	Query   Query
	// PodPort is the pod port a Service port was translated to, when the destination is a
	// Service and the query has a port.
	PodPort  *Port
	Result   Result
	Summary  string
	Groups   []PodGroup
	Pairs    []PairVerdict
	Excluded []ExcludedPod
	Warnings []string
}

// PairKey identifies a pod group pair across two verdicts.
type PairKey struct {
	Source      string
	Destination string
}

// Comparison is the answer to a query asked before and after an [Overlay].
type Comparison struct {
	Before Verdict
	After  Verdict
	// Changed lists the pairs whose result or allowed ports differ.
	Changed []PairKey
}

// ClusterPolicyRef names a ClusterNetworkPolicy and the layer of its tier.
type ClusterPolicyRef struct {
	Name  string
	Layer Layer
}
