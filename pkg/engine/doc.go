// Package engine decides whether one set of pods can open a connection to another according to
// the Kubernetes NetworkPolicies declared in a cluster.
//
// The engine is pure: callers pass in every Kubernetes object it needs, and it returns a verdict
// that explains, for the source egress side and the destination ingress side separately, which
// policies and rules allowed or blocked the connection. It performs no I/O, reads no clock and
// keeps no global state, so it can run on objects read by kubectl, by client-go, or built in a
// test.
//
// The semantics follow the upstream documentation, which wins wherever this package and upstream
// disagree:
//
//   - https://kubernetes.io/docs/concepts/services-networking/network-policies/
//   - the networking.k8s.io/v1 NetworkPolicy API reference
//
// The types carry no JSON encoding of their own. The kubectl-varco command defines the
// documented, versioned JSON format; callers that need JSON should map the fields themselves.
//
// A verdict describes what the declared policies allow. Whether traffic is actually filtered
// depends on the network plugin running in the cluster.
package engine
