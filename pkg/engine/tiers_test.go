package engine_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/suite"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	npav1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"github.com/CDimonaco/varco/pkg/engine"
)

// The tier walk follows the Tier, Priority and Action documentation of
// apis/v1beta1/clusternetworkpolicy_types.go in network-policy-api v0.3.1. The snapshot is
// twoNamespaces: frontend in "web" (10.0.1.1), backend in "shop" (10.0.2.1), asked on 8080/TCP.
type TiersSuite struct {
	suite.Suite
}

func TestTiersSuite(t *testing.T) {
	t.Parallel()
	suite.Run(t, new(TiersSuite))
}

const (
	accept = npav1beta1.ClusterNetworkPolicyRuleActionAccept
	deny   = npav1beta1.ClusterNetworkPolicyRuleActionDeny
	pass   = npav1beta1.ClusterNetworkPolicyRuleActionPass
)

// cnp returns a ClusterNetworkPolicy of tier and priority whose subject is the namespace ns.
func cnp(name string, tier npav1beta1.Tier, priority int32, ns string) npav1beta1.ClusterNetworkPolicy {
	return npav1beta1.ClusterNetworkPolicy{
		Name: name,
		Spec: npav1beta1.ClusterNetworkPolicySpec{
			Tier: tier, Priority: priority,
			Subject: npav1beta1.ClusterNetworkPolicySubject{
				Namespaces: &metav1.LabelSelector{MatchLabels: map[string]string{nameLabel: ns}},
			},
		},
	}
}

// fromWeb is an ingress rule for traffic from the namespace web.
func fromWeb(name string, action npav1beta1.ClusterNetworkPolicyRuleAction) npav1beta1.ClusterNetworkPolicyIngressRule {
	return npav1beta1.ClusterNetworkPolicyIngressRule{
		Name: name, Action: action,
		From: []npav1beta1.ClusterNetworkPolicyIngressPeer{{
			Namespaces: &metav1.LabelSelector{MatchLabels: map[string]string{nameLabel: "web"}},
		}},
	}
}

// toNetworks is an egress rule for traffic to the CIDRs.
func toNetworks(
	name string,
	action npav1beta1.ClusterNetworkPolicyRuleAction,
	cidrs ...npav1beta1.CIDR,
) npav1beta1.ClusterNetworkPolicyEgressRule {
	return npav1beta1.ClusterNetworkPolicyEgressRule{
		Name: name, Action: action, To: []npav1beta1.ClusterNetworkPolicyEgressPeer{{Networks: cidrs}},
	}
}

func ingressOf(
	p npav1beta1.ClusterNetworkPolicy,
	rules ...npav1beta1.ClusterNetworkPolicyIngressRule,
) npav1beta1.ClusterNetworkPolicy {
	p.Spec.Ingress = rules

	return p
}

func egressOf(
	p npav1beta1.ClusterNetworkPolicy,
	rules ...npav1beta1.ClusterNetworkPolicyEgressRule,
) npav1beta1.ClusterNetworkPolicy {
	p.Spec.Egress = rules

	return p
}

func (s *TiersSuite) evaluate(snap engine.Snapshot) engine.Verdict {
	verdict, err := engine.Evaluate(snap, engine.Query{
		Source: podTarget("web", "frontend"), Destination: podTarget("shop", "backend"), Port: tcp(8080),
	})
	s.Require().NoError(err)
	s.Require().Len(verdict.Pairs, 1)

	return verdict
}

func zero() *int {
	i := 0

	return &i
}

func (s *TiersSuite) TestAdminTier() {
	allowWeb := withIngress(netpol("shop", "allow-web", nil), fromPeers(nsPeer(map[string]string{nameLabel: "web"})))
	denyAll := withIngress(netpol("shop", "deny-all", nil))
	denyWeb := ingressOf(cnp("deny-web", npav1beta1.AdminTier, 10, "shop"), fromWeb("no-web", deny))
	acceptWeb := ingressOf(cnp("accept-web", npav1beta1.AdminTier, 20, "shop"), fromWeb("", accept))
	passWeb := ingressOf(cnp("pass-web", npav1beta1.AdminTier, 5, "shop"), fromWeb("to-namespaces", pass))
	acceptEgress := egressOf(cnp("accept-out", npav1beta1.AdminTier, 10, "web"), toNetworks("", accept, "0.0.0.0/0"))

	cases := []struct {
		name     string
		policies []networkingv1.NetworkPolicy
		cluster  []npav1beta1.ClusterNetworkPolicy
		result   engine.Result
		egress   engine.SideVerdict
		ingress  engine.SideVerdict
		summary  string
	}{
		{
			name: "an Admin deny beats a NetworkPolicy allow", policies: []networkingv1.NetworkPolicy{allowWeb},
			cluster: []npav1beta1.ClusterNetworkPolicy{denyWeb}, result: engine.ResultNotReachable,
			egress: engine.SideVerdict{State: engine.SideNotIsolated, Layer: engine.LayerDefault},
			ingress: engine.SideVerdict{
				State: engine.SideBlocked, Layer: engine.LayerAdmin, Selecting: []string{"shop/allow-web"},
				ClusterSelecting: []engine.ClusterPolicyRef{{Name: "deny-web", Layer: engine.LayerAdmin}},
				Denying: []engine.RuleRef{{
					Layer: engine.LayerAdmin, Policy: "deny-web", Direction: engine.DirectionIngress,
					Action: deny, RuleName: "no-web", Peer: zero(),
				}},
			},
			summary: "frontend cannot reach backend on 8080/TCP: ingress denied by admin policy deny-web",
		},
		{
			name:     "an Admin accept leaves the NetworkPolicies unconsulted",
			policies: []networkingv1.NetworkPolicy{denyAll},
			cluster:  []npav1beta1.ClusterNetworkPolicy{acceptWeb},
			result:   engine.ResultReachable,
			egress:   engine.SideVerdict{State: engine.SideNotIsolated, Layer: engine.LayerDefault},
			ingress: engine.SideVerdict{
				State: engine.SideAllowed, Layer: engine.LayerAdmin, Selecting: []string{"shop/deny-all"},
				ClusterSelecting: []engine.ClusterPolicyRef{{Name: "accept-web", Layer: engine.LayerAdmin}},
				Allowing: []engine.RuleRef{{
					Layer: engine.LayerAdmin, Policy: "accept-web", Direction: engine.DirectionIngress,
					Action: accept, Peer: zero(),
				}},
			},
		},
		{
			name: "an egress accept does not settle the ingress", policies: []networkingv1.NetworkPolicy{denyAll},
			cluster: []npav1beta1.ClusterNetworkPolicy{acceptEgress}, result: engine.ResultNotReachable,
			egress: engine.SideVerdict{
				State: engine.SideAllowed, Layer: engine.LayerAdmin,
				ClusterSelecting: []engine.ClusterPolicyRef{{Name: "accept-out", Layer: engine.LayerAdmin}},
				Allowing: []engine.RuleRef{{
					Layer: engine.LayerAdmin, Policy: "accept-out", Direction: engine.DirectionEgress,
					Action: accept, Peer: zero(),
				}},
			},
			ingress: engine.SideVerdict{
				State: engine.SideBlocked, Layer: engine.LayerNetworkPolicy, Selecting: []string{"shop/deny-all"},
			},
			summary: "frontend cannot reach backend on 8080/TCP: ingress blocked by shop/deny-all",
		},
		{
			name: "Pass hands the decision to the NetworkPolicies", policies: []networkingv1.NetworkPolicy{allowWeb},
			cluster: []npav1beta1.ClusterNetworkPolicy{passWeb, denyWeb}, result: engine.ResultReachable,
			egress: engine.SideVerdict{State: engine.SideNotIsolated, Layer: engine.LayerDefault},
			ingress: engine.SideVerdict{
				State: engine.SideAllowed, Layer: engine.LayerNetworkPolicy, Selecting: []string{"shop/allow-web"},
				ClusterSelecting: []engine.ClusterPolicyRef{
					{Name: "pass-web", Layer: engine.LayerAdmin}, {Name: "deny-web", Layer: engine.LayerAdmin},
				},
				Allowing: []engine.RuleRef{
					{
						Layer:     engine.LayerNetworkPolicy,
						Policy:    "shop/allow-web",
						Direction: engine.DirectionIngress,
						Peer:      zero(),
					},
				},
				Passed: []engine.RuleRef{{
					Layer: engine.LayerAdmin, Policy: "pass-web", Direction: engine.DirectionIngress,
					Action: pass, RuleName: "to-namespaces", Peer: zero(),
				}},
			},
		},
		{
			name: "lower priority first", cluster: []npav1beta1.ClusterNetworkPolicy{acceptWeb, denyWeb},
			result: engine.ResultNotReachable,
			egress: engine.SideVerdict{State: engine.SideNotIsolated, Layer: engine.LayerDefault},
			ingress: engine.SideVerdict{
				State: engine.SideBlocked, Layer: engine.LayerAdmin,
				ClusterSelecting: []engine.ClusterPolicyRef{
					{Name: "deny-web", Layer: engine.LayerAdmin}, {Name: "accept-web", Layer: engine.LayerAdmin},
				},
				Denying: []engine.RuleRef{{
					Layer: engine.LayerAdmin, Policy: "deny-web", Direction: engine.DirectionIngress,
					Action: deny, RuleName: "no-web", Peer: zero(),
				}},
			},
		},
		{
			name: "rules in written order", cluster: []npav1beta1.ClusterNetworkPolicy{ingressOf(
				cnp("ordered", npav1beta1.AdminTier, 10, "shop"),
				fromWeb("first", accept), fromWeb("second", deny),
			)},
			result: engine.ResultReachable,
			egress: engine.SideVerdict{State: engine.SideNotIsolated, Layer: engine.LayerDefault},
			ingress: engine.SideVerdict{
				State: engine.SideAllowed, Layer: engine.LayerAdmin,
				ClusterSelecting: []engine.ClusterPolicyRef{{Name: "ordered", Layer: engine.LayerAdmin}},
				Allowing: []engine.RuleRef{{
					Layer: engine.LayerAdmin, Policy: "ordered", Direction: engine.DirectionIngress,
					Action: accept, RuleName: "first", Peer: zero(),
				}},
			},
		},
		{
			name: "a networks deny matches the pod IP", cluster: []npav1beta1.ClusterNetworkPolicy{egressOf(
				cnp("no-shop-net", npav1beta1.AdminTier, 10, "web"),
				toNetworks("", accept, "192.168.0.0/16"), toNetworks("shop-net", deny, "10.0.2.0/24"),
			)},
			result: engine.ResultNotReachable,
			egress: engine.SideVerdict{
				State: engine.SideBlocked, Layer: engine.LayerAdmin,
				ClusterSelecting: []engine.ClusterPolicyRef{{Name: "no-shop-net", Layer: engine.LayerAdmin}},
				Denying: []engine.RuleRef{{
					Layer: engine.LayerAdmin, Policy: "no-shop-net", Direction: engine.DirectionEgress,
					Rule: 1, Action: deny, RuleName: "shop-net", Peer: zero(),
				}},
			},
			ingress: engine.SideVerdict{State: engine.SideNotIsolated, Layer: engine.LayerDefault},
			summary: "frontend cannot reach backend on 8080/TCP: egress denied by admin policy no-shop-net",
		},
		{
			name: "Baseline decides pods no NetworkPolicy selects", cluster: []npav1beta1.ClusterNetworkPolicy{
				ingressOf(cnp("baseline-deny", npav1beta1.BaselineTier, 10, "shop"), fromWeb("", deny)),
			},
			result: engine.ResultNotReachable,
			egress: engine.SideVerdict{State: engine.SideNotIsolated, Layer: engine.LayerDefault},
			ingress: engine.SideVerdict{
				State: engine.SideBlocked, Layer: engine.LayerBaseline,
				ClusterSelecting: []engine.ClusterPolicyRef{{Name: "baseline-deny", Layer: engine.LayerBaseline}},
				Denying: []engine.RuleRef{{
					Layer: engine.LayerBaseline, Policy: "baseline-deny", Direction: engine.DirectionIngress,
					Action: deny, Peer: zero(),
				}},
			},
			summary: "frontend cannot reach backend on 8080/TCP: ingress denied by baseline policy baseline-deny",
		},
		{
			name:     "Baseline is not consulted for pods a NetworkPolicy selects",
			policies: []networkingv1.NetworkPolicy{allowWeb},
			cluster: []npav1beta1.ClusterNetworkPolicy{
				ingressOf(cnp("baseline-deny", npav1beta1.BaselineTier, 10, "shop"), fromWeb("", deny)),
			},
			result: engine.ResultReachable,
			egress: engine.SideVerdict{State: engine.SideNotIsolated, Layer: engine.LayerDefault},
			ingress: engine.SideVerdict{
				State: engine.SideAllowed, Layer: engine.LayerNetworkPolicy, Selecting: []string{"shop/allow-web"},
				ClusterSelecting: []engine.ClusterPolicyRef{{Name: "baseline-deny", Layer: engine.LayerBaseline}},
				Allowing: []engine.RuleRef{
					{
						Layer:     engine.LayerNetworkPolicy,
						Policy:    "shop/allow-web",
						Direction: engine.DirectionIngress,
						Peer:      zero(),
					},
				},
			},
		},
		{
			name: "a policy for another direction does not select the side",
			cluster: []npav1beta1.ClusterNetworkPolicy{
				egressOf(cnp("egress-only", npav1beta1.AdminTier, 10, "shop"), toNetworks("", deny, "0.0.0.0/0")),
			},
			result:  engine.ResultReachable,
			egress:  engine.SideVerdict{State: engine.SideNotIsolated, Layer: engine.LayerDefault},
			ingress: engine.SideVerdict{State: engine.SideNotIsolated, Layer: engine.LayerDefault},
		},
	}
	for _, c := range cases {
		s.Run(c.name, func() {
			snap := twoNamespaces(c.policies...)
			snap.ClusterPolicies = c.cluster

			verdict := s.evaluate(snap)

			s.Equal(c.result, verdict.Result)
			c.egress.Direction, c.ingress.Direction = engine.DirectionEgress, engine.DirectionIngress
			s.Equal(c.egress, verdict.Pairs[0].Egress)
			s.Equal(c.ingress, verdict.Pairs[0].Ingress)
			if c.summary != "" {
				s.Equal(c.summary, verdict.Summary)
			}
		})
	}
}

func (s *TiersSuite) TestSamePriority() {
	acceptA := ingressOf(cnp("a", npav1beta1.AdminTier, 10, "shop"), fromWeb("", accept))
	acceptB := ingressOf(cnp("b", npav1beta1.AdminTier, 10, "shop"), fromWeb("", accept))
	denyC := ingressOf(cnp("c", npav1beta1.AdminTier, 10, "shop"), fromWeb("", deny))

	s.Run("agreeing actions decide and name every policy", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{acceptB, acceptA}

		verdict := s.evaluate(snap)

		s.Equal(engine.ResultReachable, verdict.Result)
		ingress := verdict.Pairs[0].Ingress
		s.Require().Len(ingress.Allowing, 2)
		s.Equal("a", ingress.Allowing[0].Policy)
		s.Equal("b", ingress.Allowing[1].Policy)
	})
	s.Run("disagreeing actions are undetermined and name both", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{acceptA, denyC}

		verdict := s.evaluate(snap)

		s.Equal(engine.ResultUndetermined, verdict.Result)
		ingress := verdict.Pairs[0].Ingress
		s.Equal(engine.SideUnknown, ingress.State)
		s.Equal([]engine.Missing{
			{Kind: "ClusterNetworkPolicy", Name: "a", Field: "spec.priority"},
			{Kind: "ClusterNetworkPolicy", Name: "c", Field: "spec.priority"},
		}, ingress.Missing)
		s.Len(ingress.Warnings, 1)
		s.Contains(verdict.Summary, "ClusterNetworkPolicy a shares its tier and priority")
	})
	s.Run("a lower priority decides before the conflict is reached", func() {
		first := ingressOf(cnp("first", npav1beta1.AdminTier, 1, "shop"), fromWeb("", deny))
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{acceptA, denyC, first}

		s.Equal(engine.ResultNotReachable, s.evaluate(snap).Result)
	})
}

func (s *TiersSuite) TestUndecidableRules() {
	s.Run("a rule that cannot be evaluated before a match", func() {
		nodes := egressOf(cnp("nodes", npav1beta1.AdminTier, 10, "web"), npav1beta1.ClusterNetworkPolicyEgressRule{
			Action: deny, To: []npav1beta1.ClusterNetworkPolicyEgressPeer{{Nodes: &metav1.LabelSelector{}}},
		})
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{nodes}

		verdict := s.evaluate(snap)

		s.Equal(engine.ResultUndetermined, verdict.Result)
		s.Equal([]engine.Missing{{Kind: "ClusterNetworkPolicy", Name: "nodes", Field: "spec.egress[0].to[0].nodes"}},
			verdict.Pairs[0].Egress.Missing)
		s.Equal("frontend to backend on 8080/TCP is undetermined: ClusterNetworkPolicy nodes uses "+
			"spec.egress[0].to[0].nodes, which this release cannot evaluate", verdict.Summary)
	})
	// The API server refuses these, but a manifest given with -f, or a newer CRD, can hold them:
	// varco must not pick one reading.
	s.Run("an action this release does not know", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			ingressOf(cnp("typo", npav1beta1.AdminTier, 10, "shop"), fromWeb("", "Allow"), fromWeb("", deny)),
		}

		verdict := s.evaluate(snap)

		s.Equal(engine.ResultUndetermined, verdict.Result)
		s.Equal([]engine.Missing{{Kind: "ClusterNetworkPolicy", Name: "typo", Field: "spec.ingress[0].action"}},
			verdict.Pairs[0].Ingress.Missing)
	})
	s.Run("a rule that does not match leaves its action alone", func() {
		other := fromWeb("", "Allow")
		other.From[0].Namespaces = cnp("", "", 0, "elsewhere").Spec.Subject.Namespaces
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			ingressOf(cnp("typo", npav1beta1.AdminTier, 10, "shop"), other, fromWeb("", deny)),
		}

		s.Equal(engine.ResultNotReachable, s.evaluate(snap).Result)
	})
	s.Run("a subject with two fields", func() {
		p := ingressOf(cnp("both", npav1beta1.AdminTier, 10, "shop"), fromWeb("", deny))
		p.Spec.Subject.Pods = &npav1beta1.NamespacedPod{}
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{p}

		verdict := s.evaluate(snap)

		s.Equal(engine.ResultUndetermined, verdict.Result)
		s.Equal([]engine.Missing{{Kind: "ClusterNetworkPolicy", Name: "both", Field: "spec.subject"}},
			verdict.Pairs[0].Ingress.Missing)
	})
	s.Run("a peer with two fields", func() {
		r := fromWeb("", deny)
		r.From[0].Pods = &npav1beta1.NamespacedPod{}
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			ingressOf(cnp("both", npav1beta1.AdminTier, 10, "shop"), r),
		}

		verdict := s.evaluate(snap)

		s.Equal(engine.ResultUndetermined, verdict.Result)
		s.Equal([]engine.Missing{{Kind: "ClusterNetworkPolicy", Name: "both", Field: "spec.ingress[0].from[0]"}},
			verdict.Pairs[0].Ingress.Missing)
	})
	s.Run("an unsupported policy", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			ingressOf(cnp("newer", npav1beta1.AdminTier, 10, "shop"), fromWeb("", deny)),
		}
		snap.Unsupported = []engine.UnsupportedPolicy{{Name: "newer", Field: "spec.ingress[0].newField"}}

		verdict := s.evaluate(snap)

		s.Equal(engine.ResultUndetermined, verdict.Result)
		s.Equal([]engine.Missing{{Kind: "ClusterNetworkPolicy", Name: "newer", Field: "spec.ingress[0].newField"}},
			verdict.Pairs[0].Ingress.Missing)
	})
	s.Run("an unknown tier", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			ingressOf(cnp("future", "Developer", 10, "shop"), fromWeb("", accept)),
		}

		verdict := s.evaluate(snap)

		s.Equal(engine.ResultUndetermined, verdict.Result)
		s.Equal([]engine.Missing{{Kind: "ClusterNetworkPolicy", Name: "future", Field: "spec.tier"}},
			verdict.Pairs[0].Ingress.Missing)
	})
}

func (s *TiersSuite) TestIncompleteClusterPolicies() {
	allowWeb := withIngress(netpol("shop", "allow-web", nil), fromPeers(nsPeer(map[string]string{nameLabel: "web"})))

	s.Run("a forbidden ClusterNetworkPolicy list keeps the NetworkPolicy answer", func() {
		snap := twoNamespaces(allowWeb)
		snap.Gaps = []engine.Gap{{Kind: "ClusterNetworkPolicy"}}

		verdict := s.evaluate(snap)

		s.Equal(engine.ResultUndetermined, verdict.Result)
		s.Equal(engine.ResultUndetermined, verdict.Pairs[0].Result)
		ingress := verdict.Pairs[0].Ingress
		s.Equal(engine.SideAllowed, ingress.State)
		s.Equal(engine.LayerNetworkPolicy, ingress.Layer)
		s.Equal([]engine.Missing{{Kind: "ClusterNetworkPolicy"}}, ingress.Missing)
		s.Equal([]engine.Missing{{Kind: "ClusterNetworkPolicy"}}, verdict.Pairs[0].Egress.Missing)
		s.Equal("frontend to backend on 8080/TCP is undetermined: the ClusterNetworkPolicy objects could not be read;"+
			" the policies varco evaluated allow it", verdict.Summary)
	})
	s.Run("earlier admin policies are named", func() {
		snap := twoNamespaces(allowWeb)
		snap.LegacyAdminPolicies = []string{"AdminNetworkPolicy/old-guard"}

		verdict := s.evaluate(snap)

		s.Equal(engine.ResultUndetermined, verdict.Result)
		ingress := verdict.Pairs[0].Ingress
		s.Equal(engine.SideAllowed, ingress.State)
		s.Equal([]engine.Missing{{Kind: "AdminNetworkPolicy", Name: "old-guard"}}, ingress.Missing)
		s.Equal("frontend to backend on 8080/TCP is undetermined: AdminNetworkPolicy old-guard uses the earlier"+
			" policy.networking.k8s.io/v1alpha1 API, which this release does not evaluate;"+
			" the policies varco evaluated allow it", verdict.Summary)
	})
	s.Run("a forbidden list of earlier admin policies", func() {
		snap := twoNamespaces(withIngress(netpol("shop", "deny-all", nil)))
		snap.Gaps = []engine.Gap{{Kind: "BaselineAdminNetworkPolicy"}}

		verdict := s.evaluate(snap)

		s.Equal(engine.ResultUndetermined, verdict.Result)
		s.Equal(engine.SideBlocked, verdict.Pairs[0].Ingress.State)
		s.Contains(verdict.Summary, "the BaselineAdminNetworkPolicy objects could not be read;"+
			" the policies varco evaluated block it")
	})
}

func (s *TiersSuite) TestWithoutClusterPoliciesNothingChanges() {
	allowWeb := withIngress(netpol("shop", "allow-web", nil), fromPeers(nsPeer(map[string]string{nameLabel: "web"})))
	denyAll := withEgress(netpol("web", "deny-out", nil))

	verdict := s.evaluate(twoNamespaces(allowWeb, denyAll))

	s.Equal(engine.ResultNotReachable, verdict.Result)
	s.Equal("frontend cannot reach backend on 8080/TCP: egress blocked by web/deny-out", verdict.Summary)
	s.Equal(engine.SideVerdict{
		Direction: engine.DirectionEgress, State: engine.SideBlocked, Layer: engine.LayerNetworkPolicy,
		Selecting: []string{"web/deny-out"},
	}, verdict.Pairs[0].Egress)
	s.Equal(engine.SideVerdict{
		Direction: engine.DirectionIngress, State: engine.SideAllowed, Layer: engine.LayerNetworkPolicy,
		Selecting: []string{"shop/allow-web"},
		Allowing: []engine.RuleRef{
			{
				Layer:     engine.LayerNetworkPolicy,
				Policy:    "shop/allow-web",
				Direction: engine.DirectionIngress,
				Peer:      zero(),
			},
		},
	}, verdict.Pairs[0].Ingress)
}

func (s *TiersSuite) TestWalkEdges() {
	allowWeb := withIngress(netpol("shop", "allow-web", nil), fromPeers(nsPeer(map[string]string{nameLabel: "web"})))
	otherNS := npav1beta1.ClusterNetworkPolicyIngressRule{
		Action: deny, From: []npav1beta1.ClusterNetworkPolicyIngressPeer{{
			Namespaces: &metav1.LabelSelector{MatchLabels: map[string]string{nameLabel: "elsewhere"}},
		}},
	}
	adminPass := ingressOf(cnp("admin-pass", npav1beta1.AdminTier, 10, "shop"), fromWeb("hand-over", pass))
	nodes := ingressOf(cnp("nodes", npav1beta1.AdminTier, 10, "shop"), npav1beta1.ClusterNetworkPolicyIngressRule{
		Action: deny, From: []npav1beta1.ClusterNetworkPolicyIngressPeer{{}},
	})

	for _, tier := range []npav1beta1.Tier{npav1beta1.AdminTier, npav1beta1.BaselineTier} {
		s.Run("no matching rule in the "+string(tier)+" tier falls to the default", func() {
			snap := twoNamespaces()
			snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{ingressOf(cnp("p", tier, 10, "shop"), otherNS)}

			verdict := s.evaluate(snap)

			s.Equal(engine.ResultReachable, verdict.Result)
			ingress := verdict.Pairs[0].Ingress
			s.Equal(engine.SideNotIsolated, ingress.State)
			s.Equal(engine.LayerDefault, ingress.Layer)
			s.Len(ingress.ClusterSelecting, 1)
		})
	}
	for name, other := range map[string]npav1beta1.ClusterNetworkPolicyRuleAction{"Accept": accept, "Deny": deny} {
		s.Run("same priority "+name+" and Pass are undetermined", func() {
			snap := twoNamespaces()
			snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
				ingressOf(cnp("a", npav1beta1.AdminTier, 10, "shop"), fromWeb("", other)),
				ingressOf(cnp("b", npav1beta1.AdminTier, 10, "shop"), fromWeb("", pass)),
			}

			verdict := s.evaluate(snap)

			s.Equal(engine.ResultUndetermined, verdict.Result)
			s.Equal([]engine.Missing{
				{Kind: "ClusterNetworkPolicy", Name: "a", Field: "spec.priority"},
				{Kind: "ClusterNetworkPolicy", Name: "b", Field: "spec.priority"},
			}, verdict.Pairs[0].Ingress.Missing)
		})
	}
	s.Run("a pass to unreadable NetworkPolicies is unknown", func() {
		snap := twoNamespaces()
		snap.Gaps = []engine.Gap{{Namespace: "shop", Kind: "NetworkPolicy"}}
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{adminPass}

		ingress := s.evaluate(snap).Pairs[0].Ingress

		s.Equal(engine.SideUnknown, ingress.State)
		s.Equal([]engine.Missing{{Namespace: "shop", Kind: "NetworkPolicy"}}, ingress.Missing)
		s.Len(ingress.Passed, 1)
	})
	s.Run("an Admin pass reaches the Baseline tier", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			adminPass, ingressOf(cnp("base-deny", npav1beta1.BaselineTier, 10, "shop"), fromWeb("", deny)),
		}

		ingress := s.evaluate(snap).Pairs[0].Ingress

		s.Equal(engine.SideBlocked, ingress.State)
		s.Equal(engine.LayerBaseline, ingress.Layer)
		s.Require().Len(ingress.Passed, 1)
		s.Equal("admin-pass", ingress.Passed[0].Policy)
		s.Equal("base-deny", ingress.Denying[0].Policy)
	})
	s.Run("a Baseline pass falls to the default", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			adminPass, ingressOf(cnp("base-pass", npav1beta1.BaselineTier, 10, "shop"), fromWeb("", pass)),
		}

		ingress := s.evaluate(snap).Pairs[0].Ingress

		s.Equal(engine.SideNotIsolated, ingress.State)
		s.Equal(engine.LayerDefault, ingress.Layer)
		s.Len(ingress.Passed, 2)
	})
	s.Run("an Admin rule that fails closed leaves nothing of the NetworkPolicies", func() {
		snap := twoNamespaces(allowWeb)
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{nodes}

		ingress := s.evaluate(snap).Pairs[0].Ingress

		s.Equal(engine.SideBlocked, ingress.State)
		s.Empty(ingress.Allowing)
		s.Len(ingress.Warnings, 1, "the fail-closed warning reaches the side")
	})
	s.Run("an undecidable Admin rule leaves nothing of the NetworkPolicies", func() {
		snap := twoNamespaces(allowWeb)
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{egressOf(
			cnp("nodes-out", npav1beta1.AdminTier, 10, "web"), npav1beta1.ClusterNetworkPolicyEgressRule{
				Action: deny, To: []npav1beta1.ClusterNetworkPolicyEgressPeer{{Nodes: &metav1.LabelSelector{}}},
			},
		)}
		snap.Policies = append(snap.Policies, withEgress(netpol("web", "allow-out", nil), toPeers()))

		egress := s.evaluate(snap).Pairs[0].Egress

		s.Equal(engine.SideUnknown, egress.State)
		s.Empty(egress.Allowing)
	})
	s.Run("Baseline policies by priority", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			ingressOf(cnp("late", npav1beta1.BaselineTier, 20, "shop"), fromWeb("", accept)),
			ingressOf(cnp("early", npav1beta1.BaselineTier, 10, "shop"), fromWeb("", deny)),
		}

		ingress := s.evaluate(snap).Pairs[0].Ingress

		s.Equal(engine.SideBlocked, ingress.State)
		s.Equal("early", ingress.Denying[0].Policy)
	})
	s.Run("same priority policies are listed by name", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			ingressOf(cnp("b", npav1beta1.AdminTier, 10, "shop"), otherNS),
			ingressOf(cnp("a", npav1beta1.AdminTier, 10, "shop"), otherNS),
		}

		s.Equal([]engine.ClusterPolicyRef{
			{Name: "a", Layer: engine.LayerAdmin}, {Name: "b", Layer: engine.LayerAdmin},
		}, s.evaluate(snap).Pairs[0].Ingress.ClusterSelecting)
	})
	s.Run("ingress rules do not select the egress side", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			ingressOf(cnp("in-only", npav1beta1.AdminTier, 10, "web"), otherNS),
		}

		s.Empty(s.evaluate(snap).Pairs[0].Egress.ClusterSelecting)
	})
	s.Run("a subject varco cannot decide", func() {
		snap := twoNamespaces()
		snap.Namespaces = snap.Namespaces[:1]
		p := ingressOf(cnp("by-team", npav1beta1.AdminTier, 10, "shop"), fromWeb("", accept))
		p.Spec.Subject.Namespaces = &metav1.LabelSelector{MatchLabels: map[string]string{"team": "shop"}}
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{p}

		verdict := s.evaluate(snap)

		s.Equal(engine.ResultUndetermined, verdict.Result)
		s.Equal([]engine.Missing{{Kind: "Namespace", Name: "shop"}}, verdict.Pairs[0].Ingress.Missing)
	})
	s.Run("an unknown tier is not hidden by an earlier decision", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			ingressOf(cnp("first", npav1beta1.AdminTier, 1, "shop"), fromWeb("", accept)),
			ingressOf(cnp("emergency", "Emergency", 500, "shop"), fromWeb("", deny)),
		}

		verdict := s.evaluate(snap)

		s.Equal(engine.ResultUndetermined, verdict.Result)
		s.Equal([]engine.Missing{{Kind: "ClusterNetworkPolicy", Name: "emergency", Field: "spec.tier"}},
			verdict.Pairs[0].Ingress.Missing)
	})
	s.Run("an unknown tier comes before the NetworkPolicies", func() {
		snap := twoNamespaces(allowWeb)
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			ingressOf(cnp("future", "Developer", 10, "shop"), fromWeb("", deny)),
		}

		s.Equal(engine.ResultUndetermined, s.evaluate(snap).Result)
	})
}

func (s *TiersSuite) TestIncompleteEdges() {
	gap := []engine.Gap{{Kind: "ClusterNetworkPolicy"}}

	s.Run("a pod still reaches itself", func() {
		snap := twoNamespaces()
		snap.Gaps = gap

		verdict, err := engine.Evaluate(snap, engine.Query{
			Source: podTarget("shop", "backend"), Destination: podTarget("shop", "backend"), Port: tcp(8080),
		})

		s.Require().NoError(err)
		s.Equal(engine.ResultReachable, verdict.Pairs[0].Result)
	})
	s.Run("a partial answer of the evaluated policies", func() {
		snap := twoNamespaces(withIngress(netpol("shop", "v1-only", map[string]string{"app": "backend", "v": "2"})))
		snap.Pods = append(snap.Pods[:1],
			runningPod("shop", "backend-1", "10.0.2.1", map[string]string{"app": "backend", "v": "1"}),
			runningPod("shop", "backend-2", "10.0.2.2", map[string]string{"app": "backend", "v": "2"}),
		)
		snap.Workloads = []engine.Workload{deployment("shop", "backend", map[string]string{"app": "backend"})}
		snap.Gaps = gap

		verdict, err := engine.Evaluate(snap, engine.Query{
			Source: podTarget("web", "frontend"), Destination: engine.Target{
				Kind: engine.KindDeployment, Namespace: "shop", Name: "backend",
			}, Port: tcp(8080),
		})

		s.Require().NoError(err)
		s.Equal(engine.ResultUndetermined, verdict.Result)
		s.True(strings.HasSuffix(verdict.Summary, "; the policies varco evaluated allow it for some pods only"),
			verdict.Summary)
	})
	s.Run("earlier baseline policies are named", func() {
		snap := twoNamespaces()
		snap.LegacyAdminPolicies = []string{"BaselineAdminNetworkPolicy/default"}

		s.Contains(s.evaluate(snap).Summary, "BaselineAdminNetworkPolicy default uses the earlier")
	})
	s.Run("a NetworkPolicy listed as unsupported does not touch a ClusterNetworkPolicy", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			ingressOf(cnp("deny-web", npav1beta1.AdminTier, 10, "shop"), fromWeb("", deny)),
		}
		snap.Unsupported = []engine.UnsupportedPolicy{{Namespace: "shop", Name: "deny-web", Field: "spec.x"}}

		s.Equal(engine.ResultNotReachable, s.evaluate(snap).Result)
	})
	s.Run("an unsupported field outside the rules applies to every side", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{cnp("newer", npav1beta1.AdminTier, 10, "elsewhere")}
		snap.Unsupported = []engine.UnsupportedPolicy{{Name: "newer", Field: "spec.newRules"}}

		verdict := s.evaluate(snap)

		s.Equal(engine.ResultUndetermined, verdict.Result)
		s.Equal([]engine.Missing{{Kind: "ClusterNetworkPolicy", Name: "newer", Field: "spec.newRules"}},
			verdict.Pairs[0].Egress.Missing)
	})
	s.Run("an unsupported Baseline policy is not hidden by an Admin accept", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{
			ingressOf(cnp("open", npav1beta1.AdminTier, 10, "shop"), fromWeb("", accept)),
			cnp("newer", npav1beta1.BaselineTier, 10, "elsewhere"),
		}
		snap.Unsupported = []engine.UnsupportedPolicy{{Name: "newer", Field: "spec.newRules"}}

		verdict := s.evaluate(snap)

		s.Equal(engine.ResultUndetermined, verdict.Result)
		s.Equal(engine.SideUnknown, verdict.Pairs[0].Ingress.State)
	})
	s.Run("an unsupported field inside ingress rules concerns the ingress side only", func() {
		snap := twoNamespaces()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{cnp("newer", npav1beta1.AdminTier, 10, "shop")}
		snap.Unsupported = []engine.UnsupportedPolicy{{Name: "newer", Field: "spec.ingress[0].newPeer"}}

		verdict := s.evaluate(snap)

		s.Equal(engine.SideUnknown, verdict.Pairs[0].Ingress.State)
		s.Equal(engine.SideNotIsolated, verdict.Pairs[0].Egress.State)
	})
	s.Run("a side outside the cluster misses nothing", func() {
		snap := twoNamespaces()
		snap.Gaps = gap

		verdict, err := engine.Evaluate(snap, engine.Query{
			Source: podTarget("web", "frontend"), Destination: externalTarget("8.8.8.8/32"), Port: tcp(53),
		})

		s.Require().NoError(err)
		s.Equal(engine.SideOutsideCluster, verdict.Pairs[0].Ingress.State)
		s.Empty(verdict.Pairs[0].Ingress.Missing)
	})
}
