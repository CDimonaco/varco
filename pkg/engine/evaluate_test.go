package engine_test

import (
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/suite"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/CDimonaco/varco/pkg/engine"
)

type EvaluateSuite struct {
	suite.Suite
}

func TestEvaluateSuite(t *testing.T) {
	t.Parallel()
	suite.Run(t, new(EvaluateSuite))
}

func (s *EvaluateSuite) evaluate(snap engine.Snapshot, src, dst engine.Target) engine.Verdict {
	verdict, err := engine.Evaluate(snap, engine.Query{Source: src, Destination: dst, Port: tcp(8080)})
	s.Require().NoError(err)

	return verdict
}

// twoNamespaces puts the frontend in "web" and the backend in "shop", so namespace labels and
// per-namespace gaps matter.
func twoNamespaces(policies ...networkingv1.NetworkPolicy) engine.Snapshot {
	return engine.Snapshot{
		Context:    engine.Context{Name: "kind-dev", Cluster: "kind-dev"},
		Namespaces: []corev1.Namespace{namespace("web", map[string]string{"team": "web"}), namespace("shop", nil)},
		Pods: []corev1.Pod{
			runningPod("web", "frontend", "10.0.1.1", map[string]string{"app": "frontend"}),
			runningPod("shop", "backend", "10.0.2.1", map[string]string{"app": "backend"}),
		},
		Policies: policies,
	}
}

func (s *EvaluateSuite) TestABlockedSideDecidesEvenWhenTheOtherIsUnknown() {
	snap := twoNamespaces(withIngress(netpol("shop", "deny", nil)))
	snap.Gaps = []engine.Gap{{Namespace: "web", Kind: "NetworkPolicy"}}

	verdict := s.evaluate(snap, podTarget("web", "frontend"), podTarget("shop", "backend"))

	s.Equal(engine.ResultNotReachable, verdict.Result)
	s.Equal(engine.SideUnknown, verdict.Pairs[0].Egress.State)
	s.Equal([]engine.Missing{{Namespace: "web", Kind: "NetworkPolicy"}}, verdict.Pairs[0].Egress.Missing)
}

func (s *EvaluateSuite) TestForbiddenPoliciesMakeTheVerdictUndetermined() {
	snap := twoNamespaces()
	snap.Gaps = []engine.Gap{{Namespace: "shop", Kind: "NetworkPolicy"}}

	verdict := s.evaluate(snap, podTarget("web", "frontend"), podTarget("shop", "backend"))

	s.Equal(engine.ResultUndetermined, verdict.Result)
	s.Contains(verdict.Summary, "shop")
}

func (s *EvaluateSuite) TestMissingNamespaceLabelsMatterOnlyForOtherLabels() {
	byName := withIngress(netpol("shop", "from-web", nil), fromPeers(nsPeer(map[string]string{nameLabel: "web"})))
	byTeam := withIngress(netpol("shop", "from-team", nil), fromPeers(nsPeer(map[string]string{"team": "web"})))

	for name, tc := range map[string]struct {
		policy networkingv1.NetworkPolicy
		want   engine.Result
	}{
		"name label is derived": {byName, engine.ResultReachable},
		"other labels unknown":  {byTeam, engine.ResultUndetermined},
	} {
		s.Run(name, func() {
			snap := twoNamespaces(tc.policy)
			snap.Namespaces = snap.Namespaces[1:]
			snap.Gaps = []engine.Gap{{Kind: "Namespace", Name: "web"}}

			verdict := s.evaluate(snap, podTarget("web", "frontend"), podTarget("shop", "backend"))

			s.Equal(tc.want, verdict.Result)
		})
	}
}

func (s *EvaluateSuite) TestUnsupportedPolicyMakesItsSideUnknown() {
	snap := twoNamespaces(withIngress(netpol("shop", "future", nil), networkingv1.NetworkPolicyIngressRule{}))
	snap.Unsupported = []engine.UnsupportedPolicy{{Namespace: "shop", Name: "future", Field: "spec.ingress[0].newPeer"}}

	verdict := s.evaluate(snap, podTarget("web", "frontend"), podTarget("shop", "backend"))

	s.Equal(engine.ResultUndetermined, verdict.Result)
	s.Equal(
		[]engine.Missing{{Namespace: "shop", Kind: "NetworkPolicy", Name: "future", Field: "spec.ingress[0].newPeer"}},
		verdict.Pairs[0].Ingress.Missing,
	)
	s.Contains(verdict.Summary, "spec.ingress[0].newPeer")
}

func (s *EvaluateSuite) TestSummaries() {
	deny := withIngress(netpol("shop", "default-deny", nil))

	reachable := s.evaluate(twoNamespaces(), podTarget("web", "frontend"), podTarget("shop", "backend"))
	s.Equal("frontend can reach backend on 8080/TCP", reachable.Summary)

	blocked := s.evaluate(twoNamespaces(deny), podTarget("web", "frontend"), podTarget("shop", "backend"))
	s.Equal("frontend cannot reach backend on 8080/TCP: ingress blocked by shop/default-deny", blocked.Summary)
}

func (s *EvaluateSuite) TestVerdictCarriesContextQueryAndDisclaimer() {
	q := engine.Query{Source: podTarget("web", "frontend"), Destination: podTarget("shop", "backend"), Port: tcp(8080)}

	verdict, err := engine.Evaluate(twoNamespaces(), q)
	s.Require().NoError(err)

	s.Equal(engine.Context{Name: "kind-dev", Cluster: "kind-dev"}, verdict.Context)
	s.Equal(q, verdict.Query)
	s.Contains(verdict.Warnings, engine.EnforcementNote)
}

func (s *EvaluateSuite) TestShuffledInputGivesTheSameVerdict() {
	snap := backendShop()
	snap.Pods[3].Labels = map[string]string{"app": "backend", "v": "2"}
	snap.Policies = append(snap.Policies,
		withIngress(netpol("shop", "b", map[string]string{"v": "2"})),
		withIngress(netpol("shop", "a", map[string]string{"v": "2"})))
	q := engine.Query{
		Source:      engine.Target{Kind: engine.KindDeployment, Namespace: "shop", Name: "frontend"},
		Destination: engine.Target{Kind: engine.KindService, Namespace: "shop", Name: "backend"},
		Port:        tcp(80),
	}
	want, err := engine.Evaluate(snap, q)
	s.Require().NoError(err)

	rng := rand.New(rand.NewPCG(1, 2))
	for range 20 {
		rng.Shuffle(len(snap.Pods), func(i, j int) { snap.Pods[i], snap.Pods[j] = snap.Pods[j], snap.Pods[i] })
		rng.Shuffle(len(snap.Policies), func(i, j int) {
			snap.Policies[i], snap.Policies[j] = snap.Policies[j], snap.Policies[i]
		})

		got, gotErr := engine.Evaluate(snap, q)
		s.Require().NoError(gotErr)
		s.Equal(want, got)
	}
}

func (s *EvaluateSuite) TestInvalidQueries() {
	cases := map[string]engine.Query{
		"two external endpoints": {
			Source:      externalTarget("192.0.2.1/32"),
			Destination: externalTarget("192.0.2.2/32"),
			Port:        tcp(80),
		},
		"service as source": {
			Source:      engine.Target{Kind: engine.KindService, Namespace: "shop", Name: "backend"},
			Destination: podTarget("shop", "backend-1"), Port: tcp(80),
		},
	}
	for name, q := range cases {
		s.Run(name, func() {
			_, err := engine.Evaluate(backendShop(), q)
			s.ErrorIs(err, engine.ErrInvalidQuery)
		})
	}
}

func (s *EvaluateSuite) TestInvalidSelectorInAPolicyIsUnsupported() {
	bad := withIngress(netpol("shop", "bad", nil), fromPeers(networkingv1.NetworkPolicyPeer{
		PodSelector: &metav1.LabelSelector{
			MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "app", Operator: "Near"}},
		},
	}))

	// Same namespace: a peer with only podSelector is only looked at for pods of its namespace.
	verdict := s.evaluate(shop(bad), podTarget("shop", "frontend"), podTarget("shop", "backend"))

	s.Equal(engine.ResultUndetermined, verdict.Result)
	s.Equal("spec.ingress[0].from[0].podSelector", verdict.Pairs[0].Ingress.Missing[0].Field)
}

func (s *EvaluateSuite) TestAllowedWinsOverAnUnknownRule() {
	allow := withIngress(netpol("shop", "allow", nil), networkingv1.NetworkPolicyIngressRule{})
	icmp := withIngress(netpol("shop", "icmp", nil),
		networkingv1.NetworkPolicyIngressRule{Ports: []networkingv1.NetworkPolicyPort{numberedPort("ICMP", 1)}})

	verdict := s.evaluate(twoNamespaces(allow, icmp), podTarget("web", "frontend"), podTarget("shop", "backend"))

	s.Equal(engine.ResultReachable, verdict.Result)
	s.Equal(engine.SideAllowed, verdict.Pairs[0].Ingress.State)
	s.Len(verdict.Pairs[0].Ingress.Missing, 1, "what could not be evaluated is still reported")
}

func (s *EvaluateSuite) TestSummaryDoesNotFollowInputOrder() {
	a, b := withIngress(netpol("shop", "a", nil)), withIngress(netpol("shop", "b", nil))
	want := "frontend cannot reach backend on 8080/TCP: ingress blocked by shop/a, shop/b"

	for _, order := range [][]networkingv1.NetworkPolicy{{a, b}, {b, a}} {
		verdict := s.evaluate(twoNamespaces(order...), podTarget("web", "frontend"), podTarget("shop", "backend"))
		s.Equal(want, verdict.Summary)
	}
}

func (s *EvaluateSuite) TestEgressBlockedSummary() {
	deny := withEgress(netpol("web", "no-egress", nil))

	verdict := s.evaluate(twoNamespaces(deny), podTarget("web", "frontend"), podTarget("shop", "backend"))

	s.Equal("frontend cannot reach backend on 8080/TCP: egress blocked by web/no-egress", verdict.Summary)
}

func (s *EvaluateSuite) TestPartialSummaryCountsPods() {
	snap := backendShop()
	snap.Pods = append(snap.Pods, runningPod("shop", "backend-3", "10.0.0.13", map[string]string{"app": "backend"},
		containerPort("http", 8080, corev1.ProtocolTCP)))
	snap.Pods[2].Labels = map[string]string{"app": "backend", "v": "2"}
	snap.Policies = append(snap.Policies, withIngress(netpol("shop", "v2-closed", map[string]string{"v": "2"})))

	verdict, err := engine.Evaluate(snap, engine.Query{
		Source:      engine.Target{Kind: engine.KindDeployment, Namespace: "shop", Name: "frontend"},
		Destination: engine.Target{Kind: engine.KindService, Namespace: "shop", Name: "backend"},
		Port:        tcp(80),
	})
	s.Require().NoError(err)

	s.Equal("frontend can reach 2 of 3 destination pods of backend on 80/TCP", verdict.Summary)
}

func (s *EvaluateSuite) TestUndeterminedSummaryNamesTheNamespace() {
	byTeam := withIngress(netpol("shop", "from-team", nil), fromPeers(nsPeer(map[string]string{"team": "web"})))
	snap := twoNamespaces(byTeam)
	snap.Namespaces = snap.Namespaces[1:]

	verdict := s.evaluate(snap, podTarget("web", "frontend"), podTarget("shop", "backend"))

	s.Equal(
		"frontend to backend on 8080/TCP is undetermined: the labels of namespace web could not be read",
		verdict.Summary,
	)
}

func (s *EvaluateSuite) TestFailingNameRequirementDecidesWithoutNamespaceLabels() {
	other := withIngress(netpol("shop", "from-other-team", nil), fromPeers(nsPeer(map[string]string{
		nameLabel: "other", "team": "web",
	})))
	snap := twoNamespaces(other)
	snap.Namespaces = snap.Namespaces[1:]

	verdict := s.evaluate(snap, podTarget("web", "frontend"), podTarget("shop", "backend"))

	s.Equal(engine.ResultNotReachable, verdict.Result, "the namespace is not called other, whatever its labels")
}

func (s *EvaluateSuite) TestInvalidPorts() {
	for name, port := range map[string]engine.Port{
		"lowercase protocol": {Number: 80, Protocol: "tcp"},
		"empty protocol":     {Number: 80},
		"port zero":          {Number: 0, Protocol: corev1.ProtocolTCP},
		"port too high":      {Number: 65536, Protocol: corev1.ProtocolTCP},
	} {
		s.Run(name, func() {
			_, err := engine.Evaluate(twoNamespaces(), engine.Query{
				Source: podTarget("web", "frontend"), Destination: podTarget("shop", "backend"), Port: &port,
			})
			s.ErrorIs(err, engine.ErrInvalidQuery)
		})
	}
}

func (s *EvaluateSuite) TestGapsAndUnsupportedAreScopedToTheirPolicy() {
	deny := withIngress(netpol("shop", "deny", nil))
	snap := twoNamespaces(deny)
	snap.Gaps = []engine.Gap{{Namespace: "shop", Kind: "NetworkPolicy", Name: "other"}}
	snap.Unsupported = []engine.UnsupportedPolicy{{Namespace: "web", Name: "deny", Field: "spec.x"}}

	verdict := s.evaluate(snap, podTarget("web", "frontend"), podTarget("shop", "backend"))

	s.Equal(engine.ResultNotReachable, verdict.Result)
}

// evaluatePorts asks the question without a port: which ports the source can reach.
func (s *EvaluateSuite) evaluatePorts(snap engine.Snapshot) engine.Verdict {
	q := engine.Query{Source: podTarget("web", "frontend"), Destination: podTarget("shop", "backend")}
	verdict, err := engine.Evaluate(snap, q)
	s.Require().NoError(err)
	s.Require().Len(verdict.Pairs, 1)

	return verdict
}

// Without a port the verdict is the set of ports both sides allow.
func (s *EvaluateSuite) TestPortSetWithoutPort() {
	// The frontend is in another namespace, so the peer needs a namespace selector too.
	frontend := podPeer(map[string]string{"app": "frontend"})
	frontend.NamespaceSelector = &metav1.LabelSelector{}
	ports := func(entries ...networkingv1.NetworkPolicyPort) networkingv1.NetworkPolicyIngressRule {
		return networkingv1.NetworkPolicyIngressRule{From: []networkingv1.NetworkPolicyPeer{frontend}, Ports: entries}
	}
	end := int32(30010)
	portRange := intPort(30000)
	portRange.EndPort = &end
	tcpSet := func(from, to int32) engine.PortSet { return engine.PortRangeSet(corev1.ProtocolTCP, from, to) }

	for name, tc := range map[string]struct {
		policies       []networkingv1.NetworkPolicy
		want           engine.Result
		egress         engine.SideState
		ingress        engine.SideState
		ports, ingPort engine.PortSet
		summary        string
	}{
		// An exact list, and the egress side, not isolated, allows everything.
		"exact list": {
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("shop", "allow", nil), ports(intPort(8080), intPort(9090)))},
			want:     engine.ResultReachable, egress: engine.SideNotIsolated, ingress: engine.SideAllowed,
			ports:   tcpSet(8080, 8080).Union(tcpSet(9090, 9090)),
			ingPort: tcpSet(8080, 8080).Union(tcpSet(9090, 9090)),
			summary: "frontend can reach backend on 8080/TCP, 9090/TCP",
		},
		// A port range stays a range.
		"range": {
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("shop", "allow", nil), ports(portRange))},
			want:     engine.ResultReachable, egress: engine.SideNotIsolated, ingress: engine.SideAllowed,
			ports: tcpSet(30000, 30010), ingPort: tcpSet(30000, 30010),
			summary: "frontend can reach backend on 30000-30010/TCP",
		},
		// Neither side isolated, every port and protocol.
		"nothing isolated": {
			want: engine.ResultReachable, egress: engine.SideNotIsolated, ingress: engine.SideNotIsolated,
			ports: engine.AllPorts(), ingPort: engine.AllPorts(),
			summary: "frontend can reach backend on all ports",
		},
		// No port at all.
		"ingress denies everything": {
			policies: []networkingv1.NetworkPolicy{withIngress(netpol("shop", "deny", nil))},
			want:     engine.ResultNotReachable, egress: engine.SideNotIsolated, ingress: engine.SideBlocked,
			summary: "frontend cannot reach backend on any port: ingress blocked by shop/deny",
		},
		// Both sides allow something, but not the same port.
		"no port in common": {
			policies: []networkingv1.NetworkPolicy{
				withIngress(netpol("shop", "allow", nil), ports(intPort(8080))),
				withEgress(netpol("web", "dns", nil), networkingv1.NetworkPolicyEgressRule{
					Ports: []networkingv1.NetworkPolicyPort{numberedPort(corev1.ProtocolUDP, 53)},
				}),
			},
			want: engine.ResultNotReachable, egress: engine.SideAllowed, ingress: engine.SideAllowed,
			ingPort: tcpSet(8080, 8080),
			summary: "frontend cannot reach backend on any port: egress and ingress allow no port in common",
		},
	} {
		s.Run(name, func() {
			verdict := s.evaluatePorts(twoNamespaces(tc.policies...))
			pair := verdict.Pairs[0]

			s.Equal(tc.want, verdict.Result)
			s.Equal(tc.egress, pair.Egress.State)
			s.Equal(tc.ingress, pair.Ingress.State)
			s.Equal(tc.ports, pair.Ports)
			s.Equal(tc.ingPort, pair.Ingress.Ports)
			s.Equal(tc.summary, verdict.Summary)
		})
	}
}

// A Service port says which pod port to evaluate; without one there is nothing to translate,
// and the spec does not say what a Service without port means.
func (s *EvaluateSuite) TestServiceWithoutPortIsInvalid() {
	snap := twoNamespaces()
	snap.Services = []corev1.Service{{Namespace: "shop", Name: "backend"}}

	_, err := engine.Evaluate(snap, engine.Query{
		Source:      podTarget("web", "frontend"),
		Destination: engine.Target{Kind: engine.KindService, Namespace: "shop", Name: "backend"},
	})

	s.Require().ErrorIs(err, engine.ErrInvalidQuery)
	s.ErrorContains(err, "needs a port")
}

// Without a port an allowing rule only proves its own ports, so a side where something could not
// be evaluated cannot give a complete set: it is unknown, and the pair undetermined.
func (s *EvaluateSuite) TestPortSetWithAnUnevaluatedPolicyIsUndetermined() {
	allowAll := withIngress(netpol("shop", "allow", nil), networkingv1.NetworkPolicyIngressRule{})
	dns := withEgress(netpol("web", "dns", nil), networkingv1.NetworkPolicyEgressRule{
		Ports: []networkingv1.NetworkPolicyPort{numberedPort(corev1.ProtocolUDP, 53)},
	})
	future := withEgress(netpol("web", "future", nil), toPeers(nsPeer(nil)))
	snap := twoNamespaces(allowAll, dns, future)
	snap.Unsupported = []engine.UnsupportedPolicy{{Namespace: "web", Name: "future", Field: "spec.egress[0].newPeer"}}

	verdict := s.evaluatePorts(snap)

	s.Equal(engine.ResultUndetermined, verdict.Result)
	s.Equal(engine.SideUnknown, verdict.Pairs[0].Egress.State)
	s.Equal(engine.PortRangeSet(corev1.ProtocolUDP, 53, 53), verdict.Pairs[0].Egress.Ports)
}

// The checks that do not involve the port hold without one too.
func (s *EvaluateSuite) TestInvalidQueriesWithoutPort() {
	snap := twoNamespaces()
	snap.Services = []corev1.Service{{Namespace: "shop", Name: "backend"}}
	service := engine.Target{Kind: engine.KindService, Namespace: "shop", Name: "backend"}

	for name, q := range map[string]engine.Query{
		"two external endpoints": {Source: externalTarget("1.1.1.0/24"), Destination: externalTarget("2.2.2.0/24")},
		"Service as source":      {Source: service, Destination: podTarget("web", "frontend")},
		"Service as destination": {Source: podTarget("web", "frontend"), Destination: service},
	} {
		s.Run(name, func() {
			_, err := engine.Evaluate(snap, q)
			s.ErrorIs(err, engine.ErrInvalidQuery)
		})
	}
}

// Pod groups of one destination can allow different ports; the summary then says so instead of
// naming the ports they share, which can be none.
func (s *EvaluateSuite) TestPortSetSummaryWhenGroupsDiffer() {
	// The pods exist, so the Deployment needs only its selector.
	backend := engine.Workload{
		Kind: engine.KindDeployment, Namespace: "shop", Name: "backend",
		Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "backend"}},
	}
	v1 := runningPod("shop", "backend-1", "10.0.2.1", map[string]string{"app": "backend", "v": "1"})
	v2 := runningPod("shop", "backend-2", "10.0.2.2", map[string]string{"app": "backend", "v": "2"})
	only := func(name, version string, port int32) networkingv1.NetworkPolicy {
		return withIngress(netpol("shop", name, map[string]string{"v": version}),
			networkingv1.NetworkPolicyIngressRule{Ports: []networkingv1.NetworkPolicyPort{intPort(port)}})
	}
	snap := twoNamespaces(only("v1", "1", 8080), only("v2", "2", 9090))
	snap.Pods = append(snap.Pods[:1], v1, v2)
	snap.Workloads = []engine.Workload{backend}

	verdict, err := engine.Evaluate(snap, engine.Query{
		Source:      podTarget("web", "frontend"),
		Destination: engine.Target{Kind: engine.KindDeployment, Namespace: "shop", Name: "backend"},
	})
	s.Require().NoError(err)

	s.Equal(engine.ResultReachable, verdict.Result)
	s.Equal("frontend can reach backend on ports that differ by destination pod group", verdict.Summary)
}

// Edge cases of the port set: how each kind of port entry, and each kind of side, contributes.
func (s *EvaluateSuite) TestPortSetEdgeCases() {
	icmp := numberedPort(corev1.Protocol("ICMP"), 8)
	ingress := func(entries ...networkingv1.NetworkPolicyPort) []networkingv1.NetworkPolicy {
		return []networkingv1.NetworkPolicy{withIngress(netpol("shop", "allow", nil),
			networkingv1.NetworkPolicyIngressRule{Ports: entries})}
	}
	http := containerPort("http", 8080, corev1.ProtocolTCP)
	tcp8080 := engine.PortRangeSet(corev1.ProtocolTCP, 8080, 8080)

	for name, tc := range map[string]struct {
		policies []networkingv1.NetworkPolicy
		src      engine.Target
		podPorts []corev1.ContainerPort
		want     engine.Result
		ports    engine.PortSet
		missing  string
	}{
		"rule without ports allows every port": {
			policies: ingress(), want: engine.ResultReachable, ports: engine.AllPorts(),
		},
		"only an unsupported protocol": {
			policies: ingress(icmp, icmp), want: engine.ResultUndetermined, missing: "spec.ingress[0].ports[0].protocol",
		},
		"unsupported protocol next to a supported port": {
			policies: ingress(icmp, intPort(8080)), want: engine.ResultReachable, ports: tcp8080,
		},
		"named port the pod exposes": {
			policies: ingress(namedPort("http")), podPorts: []corev1.ContainerPort{http},
			want: engine.ResultReachable, ports: tcp8080,
		},
		"named port the pod does not expose": {
			policies: ingress(namedPort("http")), want: engine.ResultNotReachable,
		},
		"explicit protocol": {
			policies: ingress(numberedPort(corev1.ProtocolUDP, 53)),
			want:     engine.ResultReachable, ports: engine.PortRangeSet(corev1.ProtocolUDP, 53, 53),
		},
		"external source allows every port on its side": {
			policies: ingress(intPort(8080)), src: externalTarget("192.0.2.0/24"),
			want: engine.ResultReachable, ports: tcp8080,
		},
		// A pod reaches itself whatever its policies say.
		"self traffic": {
			policies: ingress(intPort(8080)), src: podTarget("shop", "backend"),
			want: engine.ResultReachable, ports: engine.AllPorts(),
		},
	} {
		s.Run(name, func() {
			snap := twoNamespaces(tc.policies...)
			snap.Pods[1].Spec.Containers[0].Ports = tc.podPorts
			q := engine.Query{Source: tc.src, Destination: podTarget("shop", "backend")}
			if q.Source.Kind == "" {
				q.Source = podTarget("web", "frontend")
			}

			verdict, err := engine.Evaluate(snap, q)
			s.Require().NoError(err)
			s.Require().Len(verdict.Pairs, 1)

			s.Equal(tc.want, verdict.Result)
			s.Equal(tc.ports, verdict.Pairs[0].Ports)
			if tc.missing != "" {
				s.Require().Len(verdict.Pairs[0].Ingress.Missing, 1)
				s.Equal(tc.missing, verdict.Pairs[0].Ingress.Missing[0].Field)
			}
		})
	}
}
