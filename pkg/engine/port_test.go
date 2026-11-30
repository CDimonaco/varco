package engine_test

import (
	"testing"

	"github.com/stretchr/testify/suite"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"

	"github.com/CDimonaco/varco/pkg/engine"
)

type PortSuite struct {
	suite.Suite
}

func TestPortSuite(t *testing.T) {
	t.Parallel()
	suite.Run(t, new(PortSuite))
}

func (s *PortSuite) result(snap engine.Snapshot, port engine.Port) engine.Result {
	verdict, err := engine.Evaluate(snap, engine.Query{
		Source: podTarget("shop", "frontend"), Destination: podTarget("shop", "backend"), Port: &port,
	})
	s.Require().NoError(err)

	return verdict.Result
}

func ingressOn(ports ...networkingv1.NetworkPolicyPort) engine.Snapshot {
	return shop(withIngress(netpol("shop", "ports", map[string]string{"app": "backend"}),
		networkingv1.NetworkPolicyIngressRule{Ports: ports}))
}

func (s *PortSuite) TestEndPortIsInclusive() {
	ranged := numberedPort(corev1.ProtocolTCP, 30000)
	ranged.EndPort = new(int32(30010))
	snap := ingressOn(ranged)

	s.Equal(engine.ResultReachable, s.result(snap, engine.Port{Number: 30000, Protocol: corev1.ProtocolTCP}))
	s.Equal(engine.ResultReachable, s.result(snap, engine.Port{Number: 30010, Protocol: corev1.ProtocolTCP}))
	s.Equal(engine.ResultNotReachable, s.result(snap, engine.Port{Number: 30011, Protocol: corev1.ProtocolTCP}))
}

func (s *PortSuite) TestPortWithoutProtocolMeansTCP() {
	snap := ingressOn(intPort(8080))

	s.Equal(engine.ResultReachable, s.result(snap, engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP}))
	s.Equal(engine.ResultNotReachable, s.result(snap, engine.Port{Number: 8080, Protocol: corev1.ProtocolUDP}))
}

func (s *PortSuite) TestNamedPortIsResolvedOnTheDestinationPod() {
	snap := ingressOn(namedPort("http"))

	s.Equal(engine.ResultReachable, s.result(snap, engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP}))
	s.Equal(engine.ResultNotReachable, s.result(snap, engine.Port{Number: 9090, Protocol: corev1.ProtocolTCP}))
}

func (s *PortSuite) TestNamedPortNeedsTheSameProtocol() {
	udp := namedPort("http")
	udp.Protocol = new(corev1.ProtocolUDP)
	snap := ingressOn(udp)

	s.Equal(engine.ResultNotReachable, s.result(snap, engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP}))
	s.Equal(engine.ResultNotReachable, s.result(snap, engine.Port{Number: 8080, Protocol: corev1.ProtocolUDP}),
		"the container port named http is TCP")
}

func (s *PortSuite) TestUnknownProtocolMakesThePolicyUnsupported() {
	snap := ingressOn(numberedPort("ICMP", 1))

	verdict, err := engine.Evaluate(snap, engine.Query{
		Source: podTarget("shop", "frontend"), Destination: podTarget("shop", "backend"), Port: tcp(8080),
	})
	s.Require().NoError(err)

	s.Equal(engine.ResultUndetermined, verdict.Result)
	s.Equal(engine.SideUnknown, verdict.Pairs[0].Ingress.State)
	s.Equal([]engine.Missing{{
		Namespace: "shop", Kind: "NetworkPolicy", Name: "ports", Field: "spec.ingress[0].ports[0].protocol",
	}}, verdict.Pairs[0].Ingress.Missing)
}

func (s *PortSuite) TestEgressNamedPortIsResolvedOnTheDestination() {
	snap := shop(withEgress(netpol("shop", "egress-http", map[string]string{"app": "frontend"}),
		networkingv1.NetworkPolicyEgressRule{Ports: []networkingv1.NetworkPolicyPort{namedPort("http")}}))

	s.Equal(engine.ResultReachable, s.result(snap, engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP}),
		"only the backend defines http")
}

func (s *PortSuite) TestUnknownProtocolDoesNotMatterWhenNoPeerMatches() {
	snap := shop(withIngress(netpol("shop", "ports", map[string]string{"app": "backend"}),
		networkingv1.NetworkPolicyIngressRule{
			From:  []networkingv1.NetworkPolicyPeer{podPeer(map[string]string{"app": "nobody"})},
			Ports: []networkingv1.NetworkPolicyPort{numberedPort("ICMP", 1)},
		}))

	s.Equal(engine.ResultNotReachable, s.result(snap, engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP}))
}
