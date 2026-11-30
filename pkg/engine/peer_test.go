package engine_test

import (
	"testing"

	corev1 "k8s.io/api/core/v1"

	"github.com/stretchr/testify/suite"

	"github.com/CDimonaco/varco/pkg/engine"
)

type PeerSuite struct {
	suite.Suite
}

func TestPeerSuite(t *testing.T) {
	t.Parallel()
	suite.Run(t, new(PeerSuite))
}

func (s *PeerSuite) evaluate(snap engine.Snapshot, src, dst engine.Target) engine.Verdict {
	verdict, err := engine.Evaluate(snap, engine.Query{Source: src, Destination: dst, Port: tcp(8080)})
	s.Require().NoError(err)

	return verdict
}

func (s *PeerSuite) TestIPBlockMatchingAPodIPCountsAndWarns() {
	p := withIngress(
		netpol("shop", "allow-cidr", map[string]string{"app": "backend"}),
		fromPeers(ipPeer("10.0.0.0/24")),
	)

	verdict := s.evaluate(shop(p), podTarget("shop", "frontend"), podTarget("shop", "backend"))

	s.Equal(engine.ResultReachable, verdict.Result)
	s.Require().Len(verdict.Pairs[0].Ingress.Warnings, 1)
	s.Contains(verdict.Pairs[0].Ingress.Warnings[0], "shop/allow-cidr")
	s.Contains(verdict.Pairs[0].Ingress.Warnings[0], "network plugin")
	s.Contains(verdict.Warnings, verdict.Pairs[0].Ingress.Warnings[0])
}

func (s *PeerSuite) TestIPBlockExcept() {
	p := withIngress(netpol("shop", "allow-cidr", map[string]string{"app": "backend"}),
		fromPeers(ipPeer("10.0.0.0/24", "10.0.0.0/31")))

	verdict := s.evaluate(shop(p), podTarget("shop", "frontend"), podTarget("shop", "backend"))

	s.Equal(engine.ResultNotReachable, verdict.Result)
}

func (s *PeerSuite) TestIPv6IPBlock() {
	snap := shop(withEgress(netpol("shop", "egress-v6", map[string]string{"app": "frontend"}),
		toPeers(ipPeer("fd00::/64", "fd00::5/128"))))

	allowed := s.evaluate(snap, podTarget("shop", "frontend"), externalTarget("fd00::1/128"))
	s.Equal(engine.ResultReachable, allowed.Result)

	excepted := s.evaluate(snap, podTarget("shop", "frontend"), externalTarget("fd00::5/128"))
	s.Equal(engine.ResultNotReachable, excepted.Result)
}

func (s *PeerSuite) TestExternalDestinationOnlyEvaluatesEgress() {
	snap := shop(withEgress(netpol("shop", "egress", map[string]string{"app": "frontend"}),
		toPeers(ipPeer("203.0.113.0/24"))))

	verdict := s.evaluate(snap, podTarget("shop", "frontend"), externalTarget("203.0.113.7/32"))

	s.Equal(engine.ResultReachable, verdict.Result)
	s.Equal(engine.SideAllowed, verdict.Pairs[0].Egress.State)
	s.Equal(engine.SideOutsideCluster, verdict.Pairs[0].Ingress.State)
	s.Empty(verdict.Pairs[0].Egress.Warnings, "an external address is what ipBlock is for")
}

func (s *PeerSuite) TestExternalSourceOnlyMatchesIPBlocks() {
	snap := shop(withIngress(netpol("shop", "allow", map[string]string{"app": "backend"}),
		fromPeers(nsPeer(map[string]string{}), ipPeer("198.51.100.0/24"))))

	inside := s.evaluate(snap, externalTarget("198.51.100.9/32"), podTarget("shop", "backend"))
	s.Equal(engine.ResultReachable, inside.Result)
	s.Equal(engine.SideOutsideCluster, inside.Pairs[0].Egress.State)

	outside := s.evaluate(snap, externalTarget("192.0.2.1/32"), podTarget("shop", "backend"))
	s.Equal(engine.ResultNotReachable, outside.Result, "selectors never match an external address")
}

func (s *PeerSuite) TestCIDRPartlyInsideAnIPBlockIsUndetermined() {
	snap := shop(withEgress(netpol("shop", "egress", map[string]string{"app": "frontend"}),
		toPeers(ipPeer("203.0.113.0/25"))))

	verdict := s.evaluate(snap, podTarget("shop", "frontend"), externalTarget("203.0.113.0/24"))

	s.Equal(engine.ResultUndetermined, verdict.Result, "half of the range is allowed, half is not")
	s.Equal(engine.SideUnknown, verdict.Pairs[0].Egress.State)
	s.NotEmpty(verdict.Pairs[0].Egress.Warnings)
}

func (s *PeerSuite) TestTemplatePodsAreNeverMatchedByIPBlock() {
	snap := shop(
		withIngress(netpol("shop", "allow-cidr", map[string]string{"app": "backend"}), fromPeers(ipPeer("0.0.0.0/0"))),
	)
	snap.Workloads = []engine.Workload{deployment("shop", "worker", map[string]string{"app": "worker"})}

	verdict := s.evaluate(snap, engine.Target{Kind: engine.KindDeployment, Namespace: "shop", Name: "worker"},
		podTarget("shop", "backend"))

	s.Equal(engine.ResultNotReachable, verdict.Result)
}

func (s *PeerSuite) TestPodSelectorOnlyStaysInThePolicyNamespace() {
	snap := shop(withIngress(netpol("shop", "allow", map[string]string{"app": "backend"}),
		fromPeers(podPeer(map[string]string{"app": "frontend"}))))
	snap.Namespaces = append(snap.Namespaces, namespace("other", nil))
	snap.Pods = append(snap.Pods, runningPod("other", "frontend", "10.0.1.1", map[string]string{"app": "frontend"}))

	verdict := s.evaluate(snap, podTarget("other", "frontend"), podTarget("shop", "backend"))

	s.Equal(engine.ResultNotReachable, verdict.Result)
}

func (s *PeerSuite) TestCIDRExactlyTheIPBlockMatches() {
	snap := shop(
		withEgress(netpol("shop", "egress", map[string]string{"app": "frontend"}), toPeers(ipPeer("203.0.113.0/24"))),
	)

	verdict := s.evaluate(snap, podTarget("shop", "frontend"), externalTarget("203.0.113.0/24"))

	s.Equal(engine.ResultReachable, verdict.Result)
}

func (s *PeerSuite) TestExceptOverlappingPartOfTheTargetIsUndetermined() {
	snap := shop(withEgress(netpol("shop", "egress", map[string]string{"app": "frontend"}),
		toPeers(ipPeer("10.0.0.0/8", "10.1.2.0/24"))))

	verdict := s.evaluate(snap, podTarget("shop", "frontend"), externalTarget("10.1.0.0/16"))

	s.Equal(engine.ResultUndetermined, verdict.Result)
}

func (s *PeerSuite) TestDualStackPodMatchingOneFamilyIsUndetermined() {
	snap := shop(
		withIngress(netpol("shop", "v6-only", map[string]string{"app": "backend"}), fromPeers(ipPeer("fd00::/8"))),
	)
	snap.Pods[0].Status.PodIPs = []corev1.PodIP{{IP: "10.0.0.1"}, {IP: "fd00::1"}}

	verdict := s.evaluate(snap, podTarget("shop", "frontend"), podTarget("shop", "backend"))

	s.Equal(engine.ResultUndetermined, verdict.Result)
	s.Contains(verdict.Pairs[0].Ingress.Warnings[0], "dual-stack")
}

func (s *PeerSuite) TestPodIPWarningNamesTheRule() {
	p := withIngress(
		netpol("shop", "allow-cidr", map[string]string{"app": "backend"}),
		fromPeers(ipPeer("10.0.0.0/24")),
	)

	verdict := s.evaluate(shop(p), podTarget("shop", "frontend"), podTarget("shop", "backend"))

	s.Contains(verdict.Pairs[0].Ingress.Warnings[0], "spec.ingress[0].from[0].ipBlock")
}
