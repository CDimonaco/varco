package engine_test

import (
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	npav1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"github.com/CDimonaco/varco/pkg/engine"
)

// tcpPorts is a ClusterNetworkPolicy protocol entry for the TCP ports from to to; to 0 means the
// single port from.
func tcpPorts(from, to int32) []npav1beta1.ClusterNetworkPolicyProtocol {
	port := &npav1beta1.Port{Number: from}
	if to != 0 {
		port = &npav1beta1.Port{Range: &npav1beta1.PortRange{Start: from, End: to}}
	}

	return []npav1beta1.ClusterNetworkPolicyProtocol{
		{TCP: &npav1beta1.ClusterNetworkPolicyProtocolTCP{DestinationPort: port}},
	}
}

// onPorts restricts an ingress rule to protocols.
func onPorts(
	r npav1beta1.ClusterNetworkPolicyIngressRule, protocols []npav1beta1.ClusterNetworkPolicyProtocol,
) npav1beta1.ClusterNetworkPolicyIngressRule {
	r.Protocols = protocols

	return r
}

// portSetSnapshots are the snapshots whose answer without port is checked against asking every
// port one at a time.
func portSetSnapshots() map[string]engine.Snapshot {
	allowWeb22And8080 := withIngress(netpol("shop", "allow-web", nil), networkingv1.NetworkPolicyIngressRule{
		From: []networkingv1.NetworkPolicyPeer{nsPeer(map[string]string{nameLabel: "web"})},
		Ports: []networkingv1.NetworkPolicyPort{
			numberedPort(corev1.ProtocolTCP, 22),
			numberedPort(corev1.ProtocolTCP, 8080),
		},
	})
	snaps := map[string]engine.Snapshot{}

	// The Admin tier denies 22/TCP, a NetworkPolicy allows 22 and
	// 8080/TCP, and the Baseline tier denies everything.
	snap := twoNamespaces(allowWeb22And8080)
	snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
		ingressOf(cnp("no-ssh", npav1beta1.AdminTier, 10, "shop"), onPorts(fromWeb("ssh", deny), tcpPorts(22, 0))),
		ingressOf(cnp("closed", npav1beta1.BaselineTier, 10, "shop"), fromWeb("", deny)),
	}
	snaps["admin, NetworkPolicy and baseline"] = snap

	// No NetworkPolicy: the Baseline tier denies the low TCP ports, the default allows the rest.
	snap = twoNamespaces()
	snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
		ingressOf(
			cnp("low-closed", npav1beta1.BaselineTier, 10, "shop"),
			onPorts(fromWeb("", deny), tcpPorts(1, 1024)),
		),
	}
	snaps["baseline and default"] = snap

	// Admin accepts 80/TCP, passes 8000-8999/TCP and denies everything at a later priority; the
	// passed ports reach a NetworkPolicy that allows 8080/TCP only.
	snap = twoNamespaces(withIngress(netpol("shop", "allow-8080", nil), networkingv1.NetworkPolicyIngressRule{
		Ports: []networkingv1.NetworkPolicyPort{numberedPort(corev1.ProtocolTCP, 8080)},
	}))
	snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
		ingressOf(cnp("web-ports", npav1beta1.AdminTier, 10, "shop"),
			onPorts(fromWeb("http", accept), tcpPorts(80, 0)), onPorts(fromWeb("apps", pass), tcpPorts(8000, 8999))),
		ingressOf(cnp("rest", npav1beta1.AdminTier, 20, "shop"), fromWeb("", deny)),
	}
	snaps["accept, pass and deny in the Admin tier"] = snap

	// Two Admin policies of the same priority disagree on 443/TCP only.
	snap = twoNamespaces()
	snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
		ingressOf(cnp("a", npav1beta1.AdminTier, 10, "shop"), onPorts(fromWeb("", accept), tcpPorts(443, 0))),
		ingressOf(cnp("b", npav1beta1.AdminTier, 10, "shop"), onPorts(fromWeb("", deny), tcpPorts(400, 500))),
	}
	snaps["a same-priority conflict on some ports"] = snap

	return snaps
}

// probePorts are the ports checked one at a time: the edges of every range the snapshots name,
// and the ends of the port space, for each protocol.
func probePorts() []engine.Port {
	var ports []engine.Port
	for _, protocol := range []corev1.Protocol{corev1.ProtocolTCP, corev1.ProtocolUDP, corev1.ProtocolSCTP} {
		for _, n := range []int32{1, 21, 22, 23, 79, 80, 81, 399, 400, 442, 443, 444, 500, 501, 1024, 1025,
			7999, 8000, 8079, 8080, 8081, 8999, 9000, 65535} {
			ports = append(ports, engine.Port{Number: n, Protocol: protocol})
		}
	}

	return ports
}

// TestPortSetsMatchEveryPort checks that the answer without port equals asking every
// port one at a time, side by side.
func (s *TiersSuite) TestPortSetsMatchEveryPort() {
	for name, snap := range portSetSnapshots() {
		s.Run(name, func() {
			whole, err := engine.Evaluate(snap, engine.Query{
				Source: podTarget("web", "frontend"), Destination: podTarget("shop", "backend"),
			})
			s.Require().NoError(err)
			s.Require().Len(whole.Pairs, 1)
			pair := whole.Pairs[0]

			for _, port := range probePorts() {
				one := s.evaluateOn(snap, port)
				for _, sides := range [][2]engine.SideVerdict{{pair.Egress, one.Egress}, {pair.Ingress, one.Ingress}} {
					all, single := sides[0], sides[1]
					if single.State == engine.SideUnknown {
						s.Equal(engine.SideUnknown, all.State, "%s %v", single.Direction, port)
						s.False(all.Ports.Contains(port.Protocol, port.Number), "%s %v", single.Direction, port)

						continue
					}
					allowed := single.State == engine.SideAllowed || single.State == engine.SideNotIsolated
					got := all.State == engine.SideNotIsolated || all.Ports.Contains(port.Protocol, port.Number)
					s.Equal(allowed, got, "%s %v", single.Direction, port)
				}
			}
		})
	}
}

func (s *TiersSuite) evaluateOn(snap engine.Snapshot, port engine.Port) engine.PairVerdict {
	verdict, err := engine.Evaluate(snap, engine.Query{
		Source: podTarget("web", "frontend"), Destination: podTarget("shop", "backend"), Port: &port,
	})
	s.Require().NoError(err)
	s.Require().Len(verdict.Pairs, 1)

	return verdict.Pairs[0]
}

func (s *TiersSuite) TestPortSets() {
	query := engine.Query{Source: podTarget("web", "frontend"), Destination: podTarget("shop", "backend")}
	snaps := portSetSnapshots()

	s.Run("the listed ports name the tier that decided them", func() {
		verdict, err := engine.Evaluate(snaps["admin, NetworkPolicy and baseline"], query)
		s.Require().NoError(err)

		s.Equal(engine.ResultReachable, verdict.Result)
		ingress := verdict.Pairs[0].Ingress
		s.Equal(engine.SideAllowed, ingress.State)
		s.True(ingress.Ports.Equal(engine.PortRangeSet(corev1.ProtocolTCP, 8080, 8080)), ingress.Ports.String())
		s.Equal(engine.LayerNetworkPolicy, ingress.Layer, "the last layer any port reached")
		s.Require().Len(ingress.Denying, 1)
		s.Equal("no-ssh", ingress.Denying[0].Policy)
		s.Require().NotEmpty(ingress.Allowing)
		s.Equal(engine.LayerNetworkPolicy, ingress.Allowing[0].Layer)
		s.True(verdict.Pairs[0].Ports.Equal(engine.PortRangeSet(corev1.ProtocolTCP, 8080, 8080)))
	})
	s.Run("baseline and default split the port space", func() {
		verdict, err := engine.Evaluate(snaps["baseline and default"], query)
		s.Require().NoError(err)

		ingress := verdict.Pairs[0].Ingress
		s.Equal(engine.SideAllowed, ingress.State)
		s.Equal(engine.LayerDefault, ingress.Layer)
		s.True(ingress.Ports.Equal(engine.AllPorts().Subtract(engine.PortRangeSet(corev1.ProtocolTCP, 1, 1024))),
			ingress.Ports.String())
		s.Equal("low-closed", ingress.Denying[0].Policy)
	})
	s.Run("a conflict on some ports leaves the others known", func() {
		verdict, err := engine.Evaluate(snaps["a same-priority conflict on some ports"], query)
		s.Require().NoError(err)

		s.Equal(engine.ResultUndetermined, verdict.Result)
		ingress := verdict.Pairs[0].Ingress
		s.Equal(engine.SideUnknown, ingress.State)
		s.Equal([]engine.Missing{
			{Kind: "ClusterNetworkPolicy", Name: "a", Field: "spec.priority"},
			{Kind: "ClusterNetworkPolicy", Name: "b", Field: "spec.priority"},
		}, ingress.Missing)
		s.True(ingress.Ports.Contains(corev1.ProtocolTCP, 80), "ports outside the conflict are a lower bound")
		s.False(ingress.Ports.Contains(corev1.ProtocolTCP, 443))
	})
	s.Run("no rule matches any port", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			ingressOf(cnp("other-ns", npav1beta1.AdminTier, 10, "shop"), npav1beta1.ClusterNetworkPolicyIngressRule{
				Action: deny, From: []npav1beta1.ClusterNetworkPolicyIngressPeer{{Namespaces: nil, Pods: nil}},
			}),
		}
		snap.ClusterPolicies[0].Spec.Ingress[0].From[0].Namespaces = cnp("", "", 0, "elsewhere").Spec.Subject.Namespaces

		verdict, err := engine.Evaluate(snap, query)
		s.Require().NoError(err)

		ingress := verdict.Pairs[0].Ingress
		s.Equal(engine.SideNotIsolated, ingress.State)
		s.Equal(engine.LayerDefault, ingress.Layer)
		s.True(verdict.Pairs[0].Ports.IsAll())
	})
}

// elsewhereBaseline is a Baseline policy on shop that matches no traffic of the suite: it only
// makes the walk run on the ingress side.
func elsewhereBaseline() npav1beta1.ClusterNetworkPolicy {
	return ingressOf(cnp("elsewhere", npav1beta1.BaselineTier, 10, "shop"), npav1beta1.ClusterNetworkPolicyIngressRule{
		Action: deny, From: []npav1beta1.ClusterNetworkPolicyIngressPeer{{
			Namespaces: &metav1.LabelSelector{MatchLabels: map[string]string{nameLabel: "elsewhere"}},
		}},
	})
}

func (s *TiersSuite) anyPort(snap engine.Snapshot) engine.PairVerdict {
	verdict, err := engine.Evaluate(snap, engine.Query{
		Source: podTarget("web", "frontend"), Destination: podTarget("shop", "backend"),
	})
	s.Require().NoError(err)
	s.Require().Len(verdict.Pairs, 1)

	return verdict.Pairs[0]
}

// TestPortSetEdges covers every source of the edges the port space is cut at, and the merge of
// the pieces.
func (s *TiersSuite) TestPortSetEdges() {
	s.Run("a named port cuts at the container port it resolves to", func() {
		snap := twoNamespaces(withIngress(netpol("shop", "allow-http", nil), networkingv1.NetworkPolicyIngressRule{
			Ports: []networkingv1.NetworkPolicyPort{namedPort("http")},
		}))
		snap.Pods[1] = runningPod("shop", "backend", "10.0.2.1", map[string]string{"app": "backend"},
			containerPort("http", 8080, corev1.ProtocolTCP))
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{elsewhereBaseline()}

		ingress := s.anyPort(snap).Ingress

		s.True(ingress.Ports.Equal(engine.PortRangeSet(corev1.ProtocolTCP, 8080, 8080)), ingress.Ports.String())
	})
	s.Run("endPort ends a range", func() {
		p := numberedPort(corev1.ProtocolTCP, 8000)
		end := int32(8100)
		p.EndPort = &end
		snap := twoNamespaces(withIngress(netpol("shop", "range", nil), networkingv1.NetworkPolicyIngressRule{
			Ports: []networkingv1.NetworkPolicyPort{p},
		}))
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{elsewhereBaseline()}

		ingress := s.anyPort(snap).Ingress

		s.True(ingress.Ports.Equal(engine.PortRangeSet(corev1.ProtocolTCP, 8000, 8100)), ingress.Ports.String())
	})
	s.Run("ClusterNetworkPolicy egress ports on UDP", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			egressOf(cnp("no-dns", npav1beta1.AdminTier, 10, "web"),
				npav1beta1.ClusterNetworkPolicyEgressRule{
					Action: deny,
					To: []npav1beta1.ClusterNetworkPolicyEgressPeer{{
						Namespaces: &metav1.LabelSelector{MatchLabels: map[string]string{nameLabel: "shop"}},
					}},
					Protocols: []npav1beta1.ClusterNetworkPolicyProtocol{
						{UDP: &npav1beta1.ClusterNetworkPolicyProtocolUDP{
							DestinationPort: &npav1beta1.Port{Number: 53},
						}},
					},
				}),
		}

		egress := s.anyPort(snap).Egress

		s.True(egress.Ports.Equal(engine.AllPorts().Subtract(engine.PortRangeSet(corev1.ProtocolUDP, 53, 53))),
			egress.Ports.String())
	})
	s.Run("NetworkPolicy egress ports", func() {
		snap := twoNamespaces(withEgress(netpol("web", "out", nil), networkingv1.NetworkPolicyEgressRule{
			Ports: []networkingv1.NetworkPolicyPort{numberedPort(corev1.ProtocolTCP, 443)},
		}))
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			egressOf(cnp("elsewhere", npav1beta1.BaselineTier, 10, "web"), toNetworks("", deny, "192.0.2.0/24")),
		}

		egress := s.anyPort(snap).Egress

		s.True(egress.Ports.Equal(engine.PortRangeSet(corev1.ProtocolTCP, 443, 443)), egress.Ports.String())
	})
	s.Run("an Admin accept on every port is allowed, not open", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			ingressOf(cnp("a", npav1beta1.AdminTier, 10, "shop"), fromWeb("", accept)),
		}

		ingress := s.anyPort(snap).Ingress

		s.Equal(engine.SideAllowed, ingress.State)
		s.Equal(engine.LayerAdmin, ingress.Layer)
		s.True(ingress.Ports.IsAll())
	})
	s.Run("a range up to the last port leaves nothing to the default", func() {
		everything := &npav1beta1.Port{Range: &npav1beta1.PortRange{Start: 1, End: 65535}}
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{ingressOf(cnp("all", npav1beta1.AdminTier, 10, "shop"),
			onPorts(fromWeb("", accept), []npav1beta1.ClusterNetworkPolicyProtocol{
				{TCP: &npav1beta1.ClusterNetworkPolicyProtocolTCP{DestinationPort: everything}},
				{UDP: &npav1beta1.ClusterNetworkPolicyProtocolUDP{DestinationPort: everything}},
				{SCTP: &npav1beta1.ClusterNetworkPolicyProtocolSCTP{DestinationPort: everything}},
			}))}

		ingress := s.anyPort(snap).Ingress

		s.Equal(engine.SideAllowed, ingress.State)
		s.Equal(engine.LayerAdmin, ingress.Layer)
	})
	s.Run("the Pass rules of every port are kept", func() {
		ingress := s.anyPort(portSetSnapshots()["accept, pass and deny in the Admin tier"]).Ingress

		s.Require().Len(ingress.Passed, 1)
		s.Equal("web-ports", ingress.Passed[0].Policy)
	})
	s.Run("a conflict on every port warns once and decides no layer", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			ingressOf(cnp("a", npav1beta1.AdminTier, 10, "shop"), fromWeb("", accept)),
			ingressOf(cnp("b", npav1beta1.AdminTier, 10, "shop"), fromWeb("", deny)),
		}

		ingress := s.anyPort(snap).Ingress

		s.Equal(engine.SideUnknown, ingress.State)
		s.Empty(ingress.Layer)
		s.Len(ingress.Missing, 2)
		s.Len(ingress.Warnings, 1)
	})
	s.Run("a conflict on some ports decides no layer", func() {
		s.Empty(s.anyPort(portSetSnapshots()["a same-priority conflict on some ports"]).Ingress.Layer)
	})
}

// TestPortSetSummary names every layer that blocked some of the ports of a blocked side.
func (s *TiersSuite) TestPortSetSummary() {
	query := engine.Query{Source: podTarget("web", "frontend"), Destination: podTarget("shop", "backend")}

	s.Run("a NetworkPolicy blocks the ports an Admin deny leaves", func() {
		snap := twoNamespaces(withIngress(netpol("shop", "deny-all", nil)))
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			ingressOf(cnp("no-ssh", npav1beta1.AdminTier, 10, "shop"), onPorts(fromWeb("", deny), tcpPorts(22, 0))),
		}

		verdict, err := engine.Evaluate(snap, query)

		s.Require().NoError(err)
		s.Equal("frontend cannot reach backend on any port: ingress denied by admin policy no-ssh and blocked by"+
			" shop/deny-all", verdict.Summary)
	})
	s.Run("Admin and Baseline denies", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			ingressOf(
				cnp("admin-tcp", npav1beta1.AdminTier, 10, "shop"),
				onPorts(fromWeb("", deny), tcpPorts(1, 65535)),
			),
			ingressOf(cnp("closed", npav1beta1.BaselineTier, 10, "shop"), fromWeb("", deny)),
		}

		verdict, err := engine.Evaluate(snap, query)

		s.Require().NoError(err)
		s.Equal("frontend cannot reach backend on any port: ingress denied by admin policy admin-tcp, baseline policy"+
			" closed", verdict.Summary)
	})
}
