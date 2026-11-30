package engine_test

import (
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/stretchr/testify/suite"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"

	"github.com/CDimonaco/varco/pkg/engine"
)

type PolicySuite struct {
	suite.Suite
}

func TestPolicySuite(t *testing.T) {
	t.Parallel()
	suite.Run(t, new(PolicySuite))
}

// shop has a frontend and a backend in one namespace; each test adds policies.
func shop(policies ...networkingv1.NetworkPolicy) engine.Snapshot {
	return engine.Snapshot{
		Namespaces: []corev1.Namespace{namespace("shop", nil)},
		Pods: []corev1.Pod{
			runningPod("shop", "frontend", "10.0.0.1", map[string]string{"app": "frontend"}),
			runningPod("shop", "backend", "10.0.0.2", map[string]string{"app": "backend"},
				containerPort("http", 8080, corev1.ProtocolTCP)),
		},
		Policies: policies,
	}
}

// evaluate asks whether from can reach the backend on 8080/TCP.
func (s *PolicySuite) evaluate(snap engine.Snapshot, from string) engine.Verdict {
	verdict, err := engine.Evaluate(snap, engine.Query{
		Source: podTarget("shop", from), Destination: podTarget("shop", "backend"), Port: tcp(8080),
	})
	s.Require().NoError(err)
	s.Require().Len(verdict.Pairs, 1)

	return verdict
}

func (s *PolicySuite) TestNoPolicyMeansNotIsolated() {
	pair := s.evaluate(shop(), "frontend").Pairs[0]

	s.Equal(engine.ResultReachable, pair.Result)
	s.Equal(engine.SideNotIsolated, pair.Egress.State)
	s.Equal(engine.SideNotIsolated, pair.Ingress.State)
}

func (s *PolicySuite) TestWithoutPolicyTypesIngressIsAlwaysImplied() {
	// No policyTypes and no rules: the policy isolates for ingress only.
	p := netpol("shop", "deny", map[string]string{"app": "backend"})

	pair := s.evaluate(shop(p), "frontend").Pairs[0]

	s.Equal(engine.ResultNotReachable, pair.Result)
	s.Equal(engine.SideBlocked, pair.Ingress.State)
	s.Equal([]string{"shop/deny"}, pair.Ingress.Selecting)
}

func (s *PolicySuite) TestWithoutPolicyTypesEgressIsImpliedOnlyByEgressRules() {
	withRules := netpol("shop", "egress-dns", map[string]string{"app": "frontend"})
	withRules.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{
		{Ports: []networkingv1.NetworkPolicyPort{numberedPort(corev1.ProtocolUDP, 53)}},
	}
	withoutRules := netpol("shop", "only-ingress", map[string]string{"app": "frontend"})

	isolated := s.evaluate(shop(withRules), "frontend").Pairs[0]
	s.Equal(engine.SideBlocked, isolated.Egress.State)

	notIsolated := s.evaluate(shop(withoutRules), "frontend").Pairs[0]
	s.Equal(engine.SideNotIsolated, notIsolated.Egress.State)
}

func (s *PolicySuite) TestRulesOfSeveralPoliciesAreAdditive() {
	deny := withIngress(netpol("shop", "deny", nil))
	allow := withIngress(netpol("shop", "allow-frontend", map[string]string{"app": "backend"}),
		fromPeers(podPeer(map[string]string{"app": "frontend"})))

	pair := s.evaluate(shop(deny, allow), "frontend").Pairs[0]

	s.Equal(engine.SideAllowed, pair.Ingress.State)
	s.Equal([]string{"shop/allow-frontend", "shop/deny"}, pair.Ingress.Selecting)
}

func (s *PolicySuite) TestRuleRefIndexes() {
	p := withIngress(netpol("shop", "allow", map[string]string{"app": "backend"}),
		fromPeers(podPeer(map[string]string{"app": "nobody"})),
		networkingv1.NetworkPolicyIngressRule{
			From: []networkingv1.NetworkPolicyPeer{
				podPeer(map[string]string{"app": "nobody"}),
				podPeer(map[string]string{"app": "frontend"}),
			},
			Ports: []networkingv1.NetworkPolicyPort{
				numberedPort(corev1.ProtocolTCP, 9090),
				numberedPort(corev1.ProtocolTCP, 8080),
			},
		},
		networkingv1.NetworkPolicyIngressRule{},
	)

	allowing := s.evaluate(shop(p), "frontend").Pairs[0].Ingress.Allowing

	s.Require().Len(allowing, 2)
	s.Equal(engine.RuleRef{
		Layer: engine.LayerNetworkPolicy, Policy: "shop/allow", Direction: engine.DirectionIngress,
		Rule: 1, Peer: new(1), Port: new(1),
	}, allowing[0])
	s.Equal(2, allowing[1].Rule)
	s.Nil(allowing[1].Peer, "empty peer list")
	s.Nil(allowing[1].Port, "empty port list")
}

func (s *PolicySuite) TestBothSidesAreRequired() {
	egress := withEgress(
		netpol("shop", "frontend-dns-only", map[string]string{"app": "frontend"}),
		networkingv1.NetworkPolicyEgressRule{
			Ports: []networkingv1.NetworkPolicyPort{numberedPort(corev1.ProtocolUDP, 53)},
		},
	)

	pair := s.evaluate(shop(egress), "frontend").Pairs[0]

	s.Equal(engine.ResultNotReachable, pair.Result)
	s.Equal(engine.SideBlocked, pair.Egress.State)
	s.Equal(engine.SideNotIsolated, pair.Ingress.State)
}

func (s *PolicySuite) TestSelfTrafficIsReachableAndFlagged() {
	deny := withEgress(withIngress(netpol("shop", "deny-all", nil)))

	verdict := s.evaluate(shop(deny), "backend")

	s.Equal(engine.ResultReachable, verdict.Result)
	s.True(verdict.Pairs[0].SelfTraffic)
}

func (s *PolicySuite) TestSelfTrafficWarnsThatOnlyLocalhostIsGuaranteed() {
	verdict := s.evaluate(shop(withIngress(netpol("shop", "deny", nil))), "backend")

	s.Contains(strings.Join(verdict.Warnings, "\n"), "only traffic over localhost is guaranteed")
}

func (s *PolicySuite) TestAWorkloadAgainstItselfIsEvaluated() {
	snap := shop(withIngress(netpol("shop", "deny", nil)))
	snap.Pods = append(snap.Pods, runningPod("shop", "backend-2", "10.0.0.3", map[string]string{"app": "backend"},
		containerPort("http", 8080, corev1.ProtocolTCP)))
	snap.Workloads = []engine.Workload{deployment("shop", "backend", map[string]string{"app": "backend"})}
	backend := engine.Target{Kind: engine.KindDeployment, Namespace: "shop", Name: "backend"}

	verdict, err := engine.Evaluate(snap, engine.Query{Source: backend, Destination: backend, Port: tcp(8080)})
	s.Require().NoError(err)

	s.Equal(engine.ResultNotReachable, verdict.Result, "pods of one group talk to each other, not only to themselves")
	s.False(verdict.Pairs[0].SelfTraffic)
}

func (s *PolicySuite) TestInvalidPodSelectorOfAPolicyIsUnknown() {
	bad := netpol("shop", "bad", nil)
	bad.Spec.PodSelector.MatchExpressions = []metav1.LabelSelectorRequirement{{Key: "app", Operator: "Near"}}

	pair := s.evaluate(shop(bad), "frontend").Pairs[0]

	s.Equal(engine.SideUnknown, pair.Ingress.State)
	s.Equal("spec.podSelector", pair.Ingress.Missing[0].Field)
}
