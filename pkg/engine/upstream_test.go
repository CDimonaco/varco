package engine_test

import (
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/stretchr/testify/suite"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/CDimonaco/varco/pkg/engine"
)

// The cases in this file reproduce the NetworkPolicy conformance suite of Kubernetes v1.37.0,
// kubernetes/kubernetes test/e2e/network/netpol/network_policy.go, one upstream It() per case
// (several states of one It() become several cases). The topology follows model.go there:
// namespaces x, y and z, pods labelled pod=<name>, every pod exposing every port and protocol of
// the case as a container port named serve-<port>-<protocol>. The expectations are the upstream
// truth tables, translated call by call. Like upstream, a pod talking to itself is never checked.

type upstreamCase struct {
	// name is the upstream It() description, to find the original.
	name      string
	pods      []string
	ports     []int32
	protocols []corev1.Protocol
	policies  []networkingv1.NetworkPolicy
	// podLabels and nsLabels add labels, for the cases that update a pod or a namespace.
	podLabels map[string]map[string]string
	nsLabels  map[string]map[string]string
	probes    []upstreamProbe
}

type upstreamProbe struct {
	port     int32
	protocol corev1.Protocol
	expect   func(r reachability)
}

// reachability is an upstream truth table: from pod to pod to connected. Every pair starts
// connected, like NewReachability(pods, true).
type reachability map[string]map[string]bool

// expectPeer mirrors Reachability.ExpectPeer. An empty namespace or pod matches every value.
func (r reachability) expectPeer(fromNS, fromPod, toNS, toPod string, connected bool) {
	for from, row := range r {
		for to := range row {
			if matchesPeer(from, fromNS, fromPod) && matchesPeer(to, toNS, toPod) {
				row[to] = connected
			}
		}
	}
}

func (r reachability) expect(from, to string, connected bool) { r[from][to] = connected }

func (r reachability) expectAllIngress(to string, connected bool) {
	ns, pod, _ := strings.Cut(to, "/")
	r.expectPeer("", "", ns, pod, connected)
}

func matchesPeer(pod, ns, name string) bool {
	podNS, podName, _ := strings.Cut(pod, "/")

	return (ns == "" || ns == podNS) && (name == "" || name == podName)
}

// podIP gives each pod a fixed address, 10.0.<namespace>.<pod>, so ipBlock cases can name it.
func podIP(pod string) string {
	ns, name, _ := strings.Cut(pod, "/")

	return fmt.Sprintf("10.0.%d.%d", ns[0]-'w', name[0]-'a'+1)
}

func (c upstreamCase) snapshot() engine.Snapshot {
	snap := engine.Snapshot{Policies: c.policies}
	for _, ns := range []string{"x", "y", "z"} {
		snap.Namespaces = append(snap.Namespaces, namespace(ns, c.nsLabels[ns]))
	}
	for _, p := range c.pods {
		ns, name, _ := strings.Cut(p, "/")
		labels := map[string]string{"pod": name}
		maps.Copy(labels, c.podLabels[p])
		var ports []corev1.ContainerPort
		for _, protocol := range c.protocols {
			for _, port := range c.ports {
				ports = append(ports, containerPort(
					fmt.Sprintf("serve-%d-%s", port, strings.ToLower(string(protocol))), port, protocol))
			}
		}
		snap.Pods = append(snap.Pods, runningPod(ns, name, podIP(p), labels, ports...))
	}

	return snap
}

// expected returns the truth table of probe: everything connected, then the probe's changes.
func (c upstreamCase) expected(probe upstreamProbe) reachability {
	want := reachability{}
	for _, from := range c.pods {
		want[from] = map[string]bool{}
		for _, to := range c.pods {
			want[from][to] = true
		}
	}
	probe.expect(want)

	return want
}

type UpstreamSuite struct {
	suite.Suite
}

func TestUpstreamSuite(t *testing.T) {
	t.Parallel()
	suite.Run(t, new(UpstreamSuite))
}

func (s *UpstreamSuite) TestConformanceCases() {
	for _, tc := range upstreamCases() {
		s.Run(tc.name, func() {
			snap := tc.snapshot()
			for _, probe := range tc.probes {
				want := tc.expected(probe)
				for _, from := range tc.pods {
					for _, to := range tc.pods {
						if from == to {
							continue
						}
						s.checkPair(snap, from, to, probe, want[from][to])
					}
				}
			}
		})
	}
}

func (s *UpstreamSuite) checkPair(snap engine.Snapshot, from, to string, probe upstreamProbe, connected bool) {
	fromNS, fromName, _ := strings.Cut(from, "/")
	toNS, toName, _ := strings.Cut(to, "/")
	verdict, err := engine.Evaluate(snap, engine.Query{
		Source:      podTarget(fromNS, fromName),
		Destination: podTarget(toNS, toName),
		Port:        &engine.Port{Number: probe.port, Protocol: probe.protocol},
	})
	s.Require().NoError(err)

	want := engine.ResultNotReachable
	if connected {
		want = engine.ResultReachable
	}
	s.Equal(want, verdict.Result, "%s -> %s on %d/%s: %s", from, to, probe.port, probe.protocol, verdict.Summary)
}

// Helpers that keep the case list close to the upstream calls.

func only(fn func(r reachability)) func(r reachability) { return fn }

func noChange(reachability) {}

func tcpProbe(port int32, expect func(r reachability)) upstreamProbe {
	return upstreamProbe{port: port, protocol: corev1.ProtocolTCP, expect: expect}
}

func selectorExpr(key string, op metav1.LabelSelectorOperator, values ...string) *metav1.LabelSelector {
	return &metav1.LabelSelector{
		MatchExpressions: []metav1.LabelSelectorRequirement{{Key: key, Operator: op, Values: values}},
	}
}

func podA() map[string]string { return map[string]string{"pod": "a"} }

func tcp80() []int32 { return []int32{80} }

func tcpOnly() []corev1.Protocol { return []corev1.Protocol{corev1.ProtocolTCP} }

func upstreamCases() []upstreamCase {
	nsY := map[string]string{nameLabel: "y"}
	nsX := map[string]string{nameLabel: "x"}
	stacked81 := withIngress(netpol("x", "allow-client-a-via-ns-selector", podA()),
		networkingv1.NetworkPolicyIngressRule{From: []networkingv1.NetworkPolicyPeer{nsPeer(nsY)},
			Ports: []networkingv1.NetworkPolicyPort{numberedPort(corev1.ProtocolTCP, 81)}})
	stacked80 := withIngress(netpol("x", "allow-client-a-via-ns-selector-80", podA()),
		networkingv1.NetworkPolicyIngressRule{From: []networkingv1.NetworkPolicyPeer{nsPeer(nsY)},
			Ports: []networkingv1.NetworkPolicyPort{numberedPort(corev1.ProtocolTCP, 80)}})
	exceptB := withEgress(netpol("x", "allow-client-a-via-cidr-egress-rule", podA()),
		toPeers(ipPeer("0.0.0.0/4", podIP("x/b")+"/32")))
	ingressAndEgress := withIngress(netpol("x", "allow-client-a-via-pod-selector", podA()),
		fromPeers(podPeer(map[string]string{"pod": "b"})))
	ingressAndEgress.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{
		{Ports: []networkingv1.NetworkPolicyPort{intPort(80)}},
	}
	ingressAndEgress.Spec.PolicyTypes = []networkingv1.PolicyType{
		networkingv1.PolicyTypeEgress,
		networkingv1.PolicyTypeIngress,
	}

	cases := []upstreamCase{
		{
			name: "should support a 'default-deny-ingress' policy",
			pods: []string{"x/a", "x/b", "y/a", "y/b"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "deny-ingress", nil))},
			probes:   []upstreamProbe{tcpProbe(80, func(r reachability) { r.expectPeer("", "", "x", "", false) })},
		},
		{
			name: "should support a 'default-deny-all' policy",
			pods: []string{"x/a", "x/b", "y/a"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withEgress(withIngress(netpol("x", "deny-all", nil)))},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectPeer("", "", "x", "", false)
				r.expectPeer("x", "", "", "", false)
			})},
		},
		{
			name: "should enforce policy to allow traffic from pods within server namespace based on PodSelector",
			pods: []string{"x/a", "x/b", "x/c", "y/a"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "x-a-allows-x-b", podA()),
				fromPeers(podPeer(map[string]string{"pod": "b"})))},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectAllIngress("x/a", false)
				r.expect("x/b", "x/a", true)
			})},
		},
		{
			name: "should enforce policy to allow ingress traffic for a target",
			pods: []string{"x/a", "x/b", "y/a"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{
				withIngress(netpol("x", "deny-all", nil)),
				withIngress(netpol("x", "allow-all-to-a", podA()), fromPeers(networkingv1.NetworkPolicyPeer{
					PodSelector: &metav1.LabelSelector{}, NamespaceSelector: &metav1.LabelSelector{},
				})),
			},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectAllIngress("x/a", true)
				r.expectAllIngress("x/b", false)
			})},
		},
		{
			name: "should enforce policy to allow ingress traffic from pods in all namespaces",
			pods: []string{"x/a", "x/b", "y/a", "z/a"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "allow-from-another-ns", podA()),
				fromPeers(nsPeer(map[string]string{})))},
			probes: []upstreamProbe{tcpProbe(80, noChange)},
		},
		{
			name: "should enforce policy to allow traffic only from a different namespace, based on NamespaceSelector",
			pods: []string{"x/a", "x/b", "y/a", "z/a"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "allow-client-a-via-ns-selector", podA()),
				fromPeers(nsPeer(nsY)))},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectPeer("x", "", "x", "a", false)
				r.expectPeer("z", "", "x", "a", false)
			})},
		},
		{
			name: "should enforce policy based on PodSelector with MatchExpressions",
			pods: []string{"x/a", "x/b", "y/a"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{
				withIngress(
					netpol("x", "x-a-allows-x-b", podA()),
					fromPeers(
						networkingv1.NetworkPolicyPeer{PodSelector: selectorExpr("pod", metav1.LabelSelectorOpIn, "b")},
					),
				),
			},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectAllIngress("x/a", false)
				r.expect("x/b", "x/a", true)
			})},
		},
		{
			name: "should enforce policy based on NamespaceSelector with MatchExpressions",
			pods: []string{"x/a", "x/b", "y/a", "z/a"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{
				withIngress(
					netpol("x", "allow-ns-y-match-selector", podA()),
					fromPeers(
						networkingv1.NetworkPolicyPeer{
							NamespaceSelector: selectorExpr(nameLabel, metav1.LabelSelectorOpIn, "y"),
						},
					),
				),
			},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectPeer("x", "", "x", "a", false)
				r.expectPeer("z", "", "x", "a", false)
			})},
		},
		{
			name: "should enforce policy based on PodSelector or NamespaceSelector",
			pods: []string{"x/a", "x/b", "x/c", "y/a"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "allow-ns-y-match-selector", podA()),
				fromPeers(
					networkingv1.NetworkPolicyPeer{
						NamespaceSelector: selectorExpr(nameLabel, metav1.LabelSelectorOpNotIn, "x"),
					},
					podPeer(map[string]string{"pod": "b"}),
				))},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expect("x/a", "x/a", false)
				r.expect("x/c", "x/a", false)
			})},
		},
		{
			name:      "should enforce policy based on PodSelector and NamespaceSelector",
			pods:      []string{"x/a", "x/b", "y/a", "y/b", "z/b"},
			ports:     tcp80(),
			protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{
				withIngress(netpol("x", "allow-ns-y-podselector-and-nsselector", podA()),
					fromPeers(networkingv1.NetworkPolicyPeer{
						NamespaceSelector: selectorExpr(nameLabel, metav1.LabelSelectorOpNotIn, "x"),
						PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{"pod": "b"}},
					})),
			},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectAllIngress("x/a", false)
				r.expect("y/b", "x/a", true)
				r.expect("z/b", "x/a", true)
			})},
		},
		{
			name: "should enforce policy based on Multiple PodSelectors and NamespaceSelectors",
			pods: []string{"x/a", "x/b", "y/a", "y/b", "y/c"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "allow-ns-y-z-pod-b-c", podA()),
				fromPeers(networkingv1.NetworkPolicyPeer{
					NamespaceSelector: selectorExpr(nameLabel, metav1.LabelSelectorOpNotIn, "x"),
					PodSelector:       selectorExpr("pod", metav1.LabelSelectorOpIn, "b", "c"),
				}))},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectPeer("x", "", "x", "a", false)
				r.expect("y/a", "x/a", false)
			})},
		},
		{
			name: "should enforce policy based on any PodSelectors",
			pods: []string{"x/a", "x/b", "x/c"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "allow-ns-x-pod-b-c", podA()),
				fromPeers(podPeer(map[string]string{"pod": "b"}), podPeer(map[string]string{"pod": "c"})))},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectAllIngress("x/a", false)
				r.expect("x/b", "x/a", true)
				r.expect("x/c", "x/a", true)
			})},
		},
		{
			name: "should enforce policy based on Ports",
			pods: []string{"x/a", "x/b", "y/a", "y/b", "z/a"}, ports: []int32{81}, protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{stacked81},
			probes: []upstreamProbe{tcpProbe(81, func(r reachability) {
				r.expectPeer("x", "", "x", "a", false)
				r.expectPeer("y", "", "x", "a", true)
				r.expectPeer("z", "", "x", "a", false)
			})},
		},
		{
			name: "should enforce multiple, stacked policies with overlapping podSelectors (port 81 policy only)",
			pods: []string{"x/a", "x/b", "y/a", "y/b", "z/a"}, ports: []int32{80, 81}, protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{stacked81},
			probes: []upstreamProbe{
				tcpProbe(81, func(r reachability) {
					r.expectPeer("x", "", "x", "a", false)
					r.expectPeer("y", "", "x", "a", true)
					r.expectPeer("z", "", "x", "a", false)
				}),
				tcpProbe(80, func(r reachability) { r.expectAllIngress("x/a", false) }),
			},
		},
		{
			name: "should enforce multiple, stacked policies with overlapping podSelectors (port 81 and 80 policies)",
			pods: []string{"x/a", "x/b", "y/a", "y/b", "z/a"}, ports: []int32{80, 81}, protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{stacked81, stacked80},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectPeer("x", "", "x", "a", false)
				r.expectPeer("y", "", "x", "a", true)
				r.expectPeer("z", "", "x", "a", false)
			})},
		},
		{
			name:      "should support allow-all policy",
			pods:      []string{"x/a", "x/b", "y/a"},
			ports:     []int32{80, 81},
			protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{
				withIngress(netpol("x", "allow-all", nil), networkingv1.NetworkPolicyIngressRule{}),
			},
			probes: []upstreamProbe{tcpProbe(80, noChange), tcpProbe(81, noChange)},
		},
		{
			name: "should allow ingress access on one named port",
			pods: []string{"x/a", "x/b", "y/a"}, ports: []int32{80, 81}, protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{
				withIngress(
					netpol("x", "allow-all", nil),
					networkingv1.NetworkPolicyIngressRule{
						Ports: []networkingv1.NetworkPolicyPort{namedPort("serve-81-tcp")},
					},
				),
			},
			probes: []upstreamProbe{
				tcpProbe(81, noChange),
				tcpProbe(80, func(r reachability) { r.expectPeer("", "", "x", "", false) }),
			},
		},
		{
			name: "should allow ingress access from namespace on one named port",
			pods: []string{"x/a", "x/b", "y/a", "z/a"}, ports: []int32{80, 81}, protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "allow-client-a-via-ns-selector-80", podA()),
				networkingv1.NetworkPolicyIngressRule{
					From:  []networkingv1.NetworkPolicyPeer{nsPeer(nsY)},
					Ports: []networkingv1.NetworkPolicyPort{namedPort("serve-80-tcp")},
				})},
			probes: []upstreamProbe{
				tcpProbe(80, func(r reachability) {
					r.expectPeer("x", "", "x", "a", false)
					r.expectPeer("z", "", "x", "a", false)
				}),
				tcpProbe(81, func(r reachability) { r.expectAllIngress("x/a", false) }),
			},
		},
		{
			name: "should allow egress access on one named port",
			pods: []string{"x/a", "y/a"}, ports: []int32{80, 81}, protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{
				withEgress(
					netpol("x", "allow-egress", nil),
					networkingv1.NetworkPolicyEgressRule{
						Ports: []networkingv1.NetworkPolicyPort{namedPort("serve-80-tcp")},
					},
				),
			},
			probes: []upstreamProbe{
				tcpProbe(80, noChange),
				tcpProbe(81, func(r reachability) { r.expectPeer("x", "", "", "", false) }),
			},
		},
		{
			name: "should not allow all ports if it cannot limit to the requested port",
			pods: []string{"x/a", "y/a"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{
				withIngress(
					netpol("x", "allow-ingress-on-nonexistent-port", podA()),
					networkingv1.NetworkPolicyIngressRule{
						Ports: []networkingv1.NetworkPolicyPort{namedPort("no-such-port")},
					},
				),
			},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) { r.expectAllIngress("x/a", false) })},
		},
		{
			name: "should enforce updated policy (allow all)",
			pods: []string{"x/a", "y/a"}, ports: []int32{81}, protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "allow-all-mutate-to-deny-all", nil),
				networkingv1.NetworkPolicyIngressRule{})},
			probes: []upstreamProbe{tcpProbe(81, noChange)},
		},
		{
			name: "should enforce updated policy (updated to deny all)",
			pods: []string{"x/a", "y/a"}, ports: []int32{81}, protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "allow-all-mutate-to-deny-all", nil))},
			probes:   []upstreamProbe{tcpProbe(81, func(r reachability) { r.expectPeer("", "", "x", "", false) })},
		},
		{
			name: "should allow ingress access from updated namespace (before the label)",
			pods: []string{"x/a", "y/a"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "allow-client-a-via-ns-selector", podA()),
				fromPeers(nsPeer(map[string]string{"ns2": "updated"})))},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) { r.expectAllIngress("x/a", false) })},
		},
		{
			name: "should allow ingress access from updated namespace (after the label)",
			pods: []string{"x/a", "y/a"}, ports: tcp80(), protocols: tcpOnly(),
			nsLabels: map[string]map[string]string{"y": {"ns2": "updated"}},
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "allow-client-a-via-ns-selector", podA()),
				fromPeers(nsPeer(map[string]string{"ns2": "updated"})))},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectAllIngress("x/a", false)
				r.expectPeer("y", "", "", "", true)
			})},
		},
		{
			name: "should allow ingress access from updated pod (before the label)",
			pods: []string{"x/a", "x/b"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "allow-client-a-via-pod-selector", podA()),
				fromPeers(podPeer(map[string]string{"pod": "b", "pod2": "updated"})))},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) { r.expectAllIngress("x/a", false) })},
		},
		{
			name: "should allow ingress access from updated pod (after the label)",
			pods: []string{"x/a", "x/b"}, ports: tcp80(), protocols: tcpOnly(),
			podLabels: map[string]map[string]string{"x/b": {"pod2": "updated"}},
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "allow-client-a-via-pod-selector", podA()),
				fromPeers(podPeer(map[string]string{"pod": "b", "pod2": "updated"})))},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectAllIngress("x/a", false)
				r.expect("x/b", "x/a", true)
			})},
		},
		{
			name: "should deny ingress from pods on other namespaces",
			pods: []string{"x/a", "x/b", "y/a", "z/a"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "deny-empty-policy", nil),
				fromPeers(podPeer(map[string]string{})))},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectPeer("y", "", "x", "", false)
				r.expectPeer("z", "", "x", "", false)
			})},
		},
		{
			name: "should deny ingress access to updated pod (before the label)",
			pods: []string{"x/a", "y/a"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "deny-ingress-via-label-selector",
				map[string]string{"target": "isolated"}))},
			probes: []upstreamProbe{tcpProbe(80, noChange)},
		},
		{
			name: "should deny ingress access to updated pod (after the label)",
			pods: []string{"x/a", "y/a"}, ports: tcp80(), protocols: tcpOnly(),
			podLabels: map[string]map[string]string{"x/a": {"target": "isolated"}},
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "deny-ingress-via-label-selector",
				map[string]string{"target": "isolated"}))},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) { r.expectAllIngress("x/a", false) })},
		},
		{
			name: "should deny egress from pods based on PodSelector",
			pods: []string{"x/a", "x/b", "y/a"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withEgress(netpol("x", "deny-egress-pod-a", podA()))},
			probes:   []upstreamProbe{tcpProbe(80, func(r reachability) { r.expectPeer("x", "a", "", "", false) })},
		},
		{
			name: "should deny egress from all pods in a namespace",
			pods: []string{"x/a", "x/b", "y/a"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withEgress(netpol("x", "deny-egress-ns-x", nil))},
			probes:   []upstreamProbe{tcpProbe(80, func(r reachability) { r.expectPeer("x", "", "", "", false) })},
		},
		{
			name: "should work with Ingress, Egress specified together",
			pods: []string{"x/a", "x/b", "x/c", "y/a"}, ports: []int32{80, 81}, protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{ingressAndEgress},
			probes: []upstreamProbe{
				tcpProbe(80, func(r reachability) {
					r.expectAllIngress("x/a", false)
					r.expect("x/b", "x/a", true)
				}),
				tcpProbe(81, func(r reachability) {
					r.expectAllIngress("x/a", false)
					r.expectPeer("x", "a", "", "", false)
					r.expect("x/b", "x/a", true)
				}),
			},
		},
		{
			name:      "should support denying of egress traffic on the client side (even if the server explicitly allows this traffic)",
			pods:      []string{"x/a", "y/a", "y/b"},
			ports:     tcp80(),
			protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{
				withEgress(netpol("x", "allow-to-ns-y-pod-a", podA()), toPeers(networkingv1.NetworkPolicyPeer{
					NamespaceSelector: &metav1.LabelSelector{MatchLabels: nsY},
					PodSelector:       &metav1.LabelSelector{MatchLabels: podA()},
				})),
				withIngress(
					netpol("y", "allow-from-xa-on-ya-match-selector", podA()),
					fromPeers(networkingv1.NetworkPolicyPeer{
						NamespaceSelector: &metav1.LabelSelector{MatchLabels: nsX},
						PodSelector:       &metav1.LabelSelector{MatchLabels: podA()},
					}),
				),
				withIngress(netpol("y", "allow-from-xa-on-yb-match-selector", map[string]string{"pod": "b"}),
					fromPeers(networkingv1.NetworkPolicyPeer{
						NamespaceSelector: &metav1.LabelSelector{MatchLabels: nsX},
						PodSelector:       &metav1.LabelSelector{MatchLabels: podA()},
					})),
			},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectPeer("x", "a", "", "", false)
				r.expectPeer("", "", "y", "a", false)
				r.expectPeer("x", "a", "y", "a", true)
				r.expectPeer("", "", "y", "b", false)
			})},
		},
		{
			name:      "should enforce egress policy allowing traffic to a server in a different namespace based on PodSelector and NamespaceSelector",
			pods:      []string{"x/a", "y/a", "y/b"},
			ports:     tcp80(),
			protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withEgress(netpol("x", "allow-to-ns-y-pod-a", podA()),
				toPeers(networkingv1.NetworkPolicyPeer{
					NamespaceSelector: &metav1.LabelSelector{MatchLabels: nsY},
					PodSelector:       &metav1.LabelSelector{MatchLabels: podA()},
				}))},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectPeer("x", "a", "", "", false)
				r.expect("x/a", "y/a", true)
			})},
		},
		{
			name: "should enforce ingress policy allowing any port traffic to a server on a specific protocol",
			pods: []string{
				"x/a",
				"y/a",
			},
			ports:     tcp80(),
			protocols: []corev1.Protocol{corev1.ProtocolTCP, corev1.ProtocolUDP},
			policies: []networkingv1.NetworkPolicy{
				withIngress(
					netpol("x", "allow-ingress-by-proto", podA()),
					networkingv1.NetworkPolicyIngressRule{
						Ports: []networkingv1.NetworkPolicyPort{protocolOnly(corev1.ProtocolTCP)},
					},
				),
			},
			probes: []upstreamProbe{
				tcpProbe(80, noChange),
				{
					port:     80,
					protocol: corev1.ProtocolUDP,
					expect:   func(r reachability) { r.expectPeer("", "", "x", "a", false) },
				},
			},
		},
		{
			name:      "should enforce multiple ingress policies with ingress allow-all policy taking precedence (port 80 only)",
			pods:      []string{"x/a", "y/a"},
			ports:     []int32{81},
			protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "allow-ingress-port-80", nil),
				networkingv1.NetworkPolicyIngressRule{Ports: []networkingv1.NetworkPolicyPort{intPort(80)}})},
			probes: []upstreamProbe{tcpProbe(81, func(r reachability) { r.expectPeer("", "", "x", "", false) })},
		},
		{
			name:      "should enforce multiple ingress policies with ingress allow-all policy taking precedence (with allow-all)",
			pods:      []string{"x/a", "y/a"},
			ports:     []int32{81},
			protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{
				withIngress(netpol("x", "allow-ingress-port-80", nil),
					networkingv1.NetworkPolicyIngressRule{Ports: []networkingv1.NetworkPolicyPort{intPort(80)}}),
				withIngress(netpol("x", "allow-ingress", nil), networkingv1.NetworkPolicyIngressRule{}),
			},
			probes: []upstreamProbe{tcpProbe(81, noChange)},
		},
		{
			name:      "should enforce multiple egress policies with egress allow-all policy taking precedence (port 80 only)",
			pods:      []string{"x/a", "y/a"},
			ports:     []int32{81},
			protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withEgress(netpol("x", "allow-egress-port-80", nil),
				networkingv1.NetworkPolicyEgressRule{Ports: []networkingv1.NetworkPolicyPort{intPort(80)}})},
			probes: []upstreamProbe{tcpProbe(81, func(r reachability) { r.expectPeer("x", "", "", "", false) })},
		},
		{
			name:      "should enforce multiple egress policies with egress allow-all policy taking precedence (with allow-all)",
			pods:      []string{"x/a", "y/a"},
			ports:     []int32{81},
			protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{
				withEgress(netpol("x", "allow-egress-port-80", nil),
					networkingv1.NetworkPolicyEgressRule{Ports: []networkingv1.NetworkPolicyPort{intPort(80)}}),
				withEgress(netpol("x", "allow-egress", nil), networkingv1.NetworkPolicyEgressRule{}),
			},
			probes: []upstreamProbe{tcpProbe(81, noChange)},
		},
		{
			name: "should stop enforcing policies after they are deleted (before)",
			pods: []string{"x/a", "y/a"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withEgress(withIngress(netpol("x", "deny-all", nil)))},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectPeer("x", "", "", "", false)
				r.expectPeer("", "", "x", "", false)
			})},
		},
		{
			name: "should stop enforcing policies after they are deleted (after)",
			pods: []string{"x/a", "y/a"}, ports: tcp80(), protocols: tcpOnly(),
			probes: []upstreamProbe{tcpProbe(80, noChange)},
		},
		{
			name:      "should allow egress access to server in CIDR block",
			pods:      []string{"x/a", "y/a", "y/b"},
			ports:     tcp80(),
			protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{
				withEgress(netpol("x", "allow-client-a-via-cidr-egress-rule", podA()),
					toPeers(ipPeer(podIP("y/b")+"/32"))),
			},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectPeer("x", "a", "", "", false)
				r.expect("x/a", "y/b", true)
			})},
		},
		{
			name: "should enforce except clause while egress access to server in CIDR block",
			pods: []string{"x/a", "x/b", "x/c"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{exceptB},
			probes:   []upstreamProbe{tcpProbe(80, func(r reachability) { r.expect("x/a", "x/b", false) })},
		},
		{
			name: "should ensure an IP overlapping both IPBlock.CIDR and IPBlock.Except is allowed (except only)",
			pods: []string{"x/a", "x/b", "x/c"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{exceptB},
			probes:   []upstreamProbe{tcpProbe(80, func(r reachability) { r.expect("x/a", "x/b", false) })},
		},
		{
			name:      "should ensure an IP overlapping both IPBlock.CIDR and IPBlock.Except is allowed (updated to the pod IP)",
			pods:      []string{"x/a", "x/b", "x/c"},
			ports:     tcp80(),
			protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{
				withEgress(netpol("x", "allow-client-a-via-cidr-egress-rule", podA()),
					toPeers(ipPeer(podIP("x/b")+"/32"))),
			},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectPeer("x", "a", "", "", false)
				r.expect("x/a", "x/b", true)
			})},
		},
		{
			name:      "should enforce policies to check ingress and egress policies can be controlled independently based on PodSelector (egress only)",
			pods:      []string{"x/a", "x/b", "y/a"},
			ports:     tcp80(),
			protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withEgress(netpol("x", "allow-egress-for-target", podA()),
				networkingv1.NetworkPolicyEgressRule{})},
			probes: []upstreamProbe{tcpProbe(80, noChange)},
		},
		{
			name:      "should enforce policies to check ingress and egress policies can be controlled independently based on PodSelector (with deny ingress)",
			pods:      []string{"x/a", "x/b", "y/a"},
			ports:     tcp80(),
			protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{
				withEgress(netpol("x", "allow-egress-for-target", podA()), networkingv1.NetworkPolicyEgressRule{}),
				withIngress(netpol("x", "deny-ingress-via-label-selector", podA())),
			},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) { r.expectAllIngress("x/a", false) })},
		},
		{
			name:      "should not mistakenly treat 'protocol: SCTP' as 'protocol: TCP', even if the plugin doesn't support SCTP",
			pods:      []string{"x/a", "y/a"},
			ports:     []int32{81},
			protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{
				withIngress(netpol("x", "deny-ingress", nil)),
				withIngress(
					netpol("x", "allow-only-sctp-ingress-on-port-81", podA()),
					networkingv1.NetworkPolicyIngressRule{
						Ports: []networkingv1.NetworkPolicyPort{numberedPort(corev1.ProtocolSCTP, 81)},
					},
				),
			},
			probes: []upstreamProbe{tcpProbe(81, func(r reachability) { r.expectPeer("", "", "x", "", false) })},
		},
		{
			name:      "should properly isolate pods that are selected by a policy allowing SCTP, even if the plugin doesn't support SCTP",
			pods:      []string{"x/a", "y/a"},
			ports:     []int32{81},
			protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{
				withIngress(
					netpol("x", "allow-only-sctp-ingress-on-port-80", podA()),
					networkingv1.NetworkPolicyIngressRule{
						Ports: []networkingv1.NetworkPolicyPort{numberedPort(corev1.ProtocolSCTP, 80)},
					},
				),
			},
			probes: []upstreamProbe{tcpProbe(81, func(r reachability) { r.expectAllIngress("x/a", false) })},
		},
		{
			name: "should not allow access by TCP when a policy specifies only UDP",
			pods: []string{"x/a", "y/a"}, ports: []int32{81}, protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{
				withIngress(
					netpol("x", "allow-only-udp-ingress-on-port-81", podA()),
					networkingv1.NetworkPolicyIngressRule{
						Ports: []networkingv1.NetworkPolicyPort{numberedPort(corev1.ProtocolUDP, 81)},
					},
				),
			},
			probes: []upstreamProbe{tcpProbe(81, func(r reachability) { r.expectAllIngress("x/a", false) })},
		},
		{
			name:      "should enforce policy to allow traffic based on NamespaceSelector with MatchLabels using default ns label",
			pods:      []string{"x/a", "x/b", "y/a", "z/a"},
			ports:     tcp80(),
			protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{withIngress(
				netpol("x", "allow-client-a-via-ns-selector-for-immutable-ns-label", podA()), fromPeers(nsPeer(nsY)))},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
				r.expectPeer("x", "", "x", "a", false)
				r.expectPeer("z", "", "x", "a", false)
			})},
		},
		{
			name: "should enforce policy based on NamespaceSelector with MatchExpressions using default ns label",
			pods: []string{"x/a", "x/b", "y/a", "z/a"}, ports: tcp80(), protocols: tcpOnly(),
			policies: []networkingv1.NetworkPolicy{
				withEgress(
					netpol("x", "allow-ns-y-match-selector-for-immutable-ns-label", podA()),
					toPeers(
						networkingv1.NetworkPolicyPeer{
							NamespaceSelector: selectorExpr(nameLabel, metav1.LabelSelectorOpNotIn, "y"),
						},
					),
				),
			},
			probes: []upstreamProbe{tcpProbe(80, func(r reachability) { r.expectPeer("x", "a", "y", "", false) })},
		},
	}

	// The UDP and SCTP contexts of the upstream file repeat three TCP cases with another protocol.
	for _, protocol := range []corev1.Protocol{corev1.ProtocolUDP, corev1.ProtocolSCTP} {
		cases = append(cases,
			upstreamCase{
				name: fmt.Sprintf("%s: should support a 'default-deny-ingress' policy", protocol),
				pods: []string{"x/a", "x/b", "y/a", "y/b"}, ports: tcp80(), protocols: []corev1.Protocol{protocol},
				policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "deny-all", nil))},
				probes: []upstreamProbe{{port: 80, protocol: protocol, expect: only(func(r reachability) {
					r.expectPeer("", "", "x", "", false)
				})}},
			},
			upstreamCase{
				name: fmt.Sprintf("%s: should enforce policy based on Ports", protocol),
				pods: []string{
					"x/a",
					"x/b",
					"y/a",
					"y/b",
					"z/a",
				},
				ports:     []int32{81},
				protocols: []corev1.Protocol{protocol},
				policies: []networkingv1.NetworkPolicy{withIngress(netpol("x", "allow-ingress-on-port-81-ns-x", podA()),
					networkingv1.NetworkPolicyIngressRule{
						From:  []networkingv1.NetworkPolicyPeer{nsPeer(nsY)},
						Ports: []networkingv1.NetworkPolicyPort{numberedPort(protocol, 81)},
					})},
				probes: []upstreamProbe{{port: 81, protocol: protocol, expect: func(r reachability) {
					r.expectPeer("x", "", "x", "a", false)
					r.expectPeer("y", "", "x", "a", true)
					r.expectPeer("z", "", "x", "a", false)
				}}},
			},
			upstreamCase{
				name: fmt.Sprintf(
					"%s: should enforce policy to allow traffic only from a pod in a different namespace based on PodSelector and NamespaceSelector",
					protocol,
				),
				pods: []string{
					"x/a",
					"x/b",
					"y/a",
					"y/b",
					"z/a",
				},
				ports:     tcp80(),
				protocols: []corev1.Protocol{protocol},
				policies: []networkingv1.NetworkPolicy{
					withIngress(netpol("x", "allow-ns-y-pod-a-via-namespace-pod-selector", podA()),
						fromPeers(networkingv1.NetworkPolicyPeer{
							NamespaceSelector: &metav1.LabelSelector{MatchLabels: nsY},
							PodSelector:       &metav1.LabelSelector{MatchLabels: podA()},
						})),
				},
				probes: []upstreamProbe{{port: 80, protocol: protocol, expect: func(r reachability) {
					r.expectAllIngress("x/a", false)
					r.expect("y/a", "x/a", true)
				}}},
			},
		)
	}

	return append(cases, upstreamCase{
		name:      "should enforce policy to allow traffic only from a pod in a different namespace based on PodSelector and NamespaceSelector",
		pods:      []string{"x/a", "x/b", "y/a", "y/b", "z/a"},
		ports:     tcp80(),
		protocols: tcpOnly(),
		policies: []networkingv1.NetworkPolicy{
			withIngress(netpol("x", "allow-ns-y-pod-a-via-namespace-pod-selector", podA()),
				fromPeers(networkingv1.NetworkPolicyPeer{
					NamespaceSelector: &metav1.LabelSelector{MatchLabels: nsY},
					PodSelector:       &metav1.LabelSelector{MatchLabels: podA()},
				})),
		},
		probes: []upstreamProbe{tcpProbe(80, func(r reachability) {
			r.expectAllIngress("x/a", false)
			r.expect("y/a", "x/a", true)
		})},
	})
}
