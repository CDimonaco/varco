package engine_test

import (
	"net/netip"
	"strings"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"

	"github.com/stretchr/testify/suite"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/CDimonaco/varco/pkg/engine"
)

type ResolveSuite struct {
	suite.Suite
}

func TestResolveSuite(t *testing.T) {
	t.Parallel()
	suite.Run(t, new(ResolveSuite))
}

// backendShop has a frontend Deployment with two pods and a backend Service in front of two
// backend pods exposing a named port.
func backendShop() engine.Snapshot {
	front := map[string]string{"app": "frontend"}
	back := map[string]string{"app": "backend"}
	http := containerPort("http", 8080, corev1.ProtocolTCP)

	return engine.Snapshot{
		Namespaces: []corev1.Namespace{namespace("shop", nil)},
		Workloads:  []engine.Workload{deployment("shop", "frontend", front)},
		Services: []corev1.Service{{
			Namespace: "shop", Name: "backend",
			Spec: corev1.ServiceSpec{
				Selector: back,
				Ports: []corev1.ServicePort{
					{Port: 80, Protocol: corev1.ProtocolTCP, TargetPort: intstr.FromString("http")},
				},
			},
		}},
		Pods: []corev1.Pod{
			runningPod("shop", "frontend-1", "10.0.0.1", front),
			runningPod("shop", "frontend-2", "10.0.0.2", front),
			runningPod("shop", "backend-1", "10.0.0.11", back, http),
			runningPod("shop", "backend-2", "10.0.0.12", back, http),
		},
	}
}

// evaluate asks whether the frontend Deployment can reach the backend Service on 80/TCP.
func (s *ResolveSuite) evaluate(snap engine.Snapshot) engine.Verdict {
	verdict, err := engine.Evaluate(snap, engine.Query{
		Source:      engine.Target{Kind: engine.KindDeployment, Namespace: "shop", Name: "frontend"},
		Destination: engine.Target{Kind: engine.KindService, Namespace: "shop", Name: "backend"},
		Port:        tcp(80),
	})
	s.Require().NoError(err)

	return verdict
}

func (s *ResolveSuite) TestWorkloadAndServiceResolveToGroupedPods() {
	verdict := s.evaluate(backendShop())

	// Source groups come first, then destination groups.
	s.Require().Len(verdict.Groups, 2)
	s.Equal("source:shop/frontend-1", verdict.Groups[0].ID)
	s.Len(verdict.Groups[0].Pods, 2)
	s.Equal(engine.OriginRunning, verdict.Groups[0].Origin)
	s.Equal(
		[]engine.PodRef{
			{Name: "backend-1", IPs: []netip.Addr{mustAddr("10.0.0.11")}},
			{Name: "backend-2", IPs: []netip.Addr{mustAddr("10.0.0.12")}},
		},
		verdict.Groups[1].Pods,
	)
	s.Len(verdict.Pairs, 1, "one group per side gives one pair")
}

func (s *ResolveSuite) TestServicePortIsTranslatedToTheNamedTargetPort() {
	verdict := s.evaluate(backendShop())

	s.Equal(&engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP}, verdict.PodPort)
}

func (s *ResolveSuite) TestServicePortThatDoesNotExistIsAnError() {
	_, err := engine.Evaluate(backendShop(), engine.Query{
		Source:      engine.Target{Kind: engine.KindDeployment, Namespace: "shop", Name: "frontend"},
		Destination: engine.Target{Kind: engine.KindService, Namespace: "shop", Name: "backend"},
		Port:        tcp(443),
	})

	s.ErrorIs(err, engine.ErrInvalidQuery)
}

func (s *ResolveSuite) TestServiceWithoutSelectorIsUndetermined() {
	snap := backendShop()
	snap.Services[0].Spec.Selector = nil

	verdict := s.evaluate(snap)

	s.Equal(engine.ResultUndetermined, verdict.Result)
	s.Contains(verdict.Summary, "selector")
}

func (s *ResolveSuite) TestExcludedPods() {
	snap := backendShop()
	snap.Pods[2].Spec.HostNetwork = true
	snap.Pods[3].Status.Phase = corev1.PodSucceeded
	snap.Pods[1].Status.PodIP = ""

	verdict := s.evaluate(snap)

	s.Equal([]engine.ExcludedPod{
		{Pod: "shop/backend-1", Reason: engine.ExcludedHostNetwork},
		{Pod: "shop/backend-2", Reason: engine.ExcludedTerminated},
		{Pod: "shop/frontend-2", Reason: engine.ExcludedNoIP},
	}, verdict.Excluded)
	s.Equal(engine.ResultUndetermined, verdict.Result, "no destination pod is left")
}

func (s *ResolveSuite) TestDifferentLabelsGiveSeveralGroupsAndAPartialResult() {
	snap := backendShop()
	snap.Pods[3].Labels = map[string]string{"app": "backend", "v": "2"}
	snap.Policies = append(snap.Policies, withIngress(netpol("shop", "v2-closed", map[string]string{"v": "2"})))

	verdict := s.evaluate(snap)

	s.Equal(engine.ResultPartial, verdict.Result)
	s.Len(verdict.Pairs, 2)
	s.Contains(verdict.Summary, "1 of 2")
}

func (s *ResolveSuite) TestIPBlockMatchesSplitAGroup() {
	snap := backendShop()
	snap.Policies = append(
		snap.Policies,
		withIngress(netpol("shop", "from-one-ip", map[string]string{"app": "backend"}),
			fromPeers(ipPeer("10.0.0.1/32"))),
	)

	verdict := s.evaluate(snap)

	s.Equal(engine.ResultPartial, verdict.Result, "frontend-1 matches the ipBlock, frontend-2 does not")
	s.Len(verdict.Groups, 3)
}

func (s *ResolveSuite) TestWorkloadWithoutPodsUsesItsTemplate() {
	snap := backendShop()
	snap.Pods = snap.Pods[2:]

	verdict := s.evaluate(snap)

	s.Equal(engine.ResultReachable, verdict.Result)
	s.Equal(engine.OriginNotDeployed, verdict.Groups[0].Origin)
	s.Equal([]engine.PodRef{{Name: "frontend"}}, verdict.Groups[0].Pods)
}

func (s *ResolveSuite) TestUnknownTargetIsAnError() {
	_, err := engine.Evaluate(backendShop(), engine.Query{
		Source: podTarget("shop", "nope"), Destination: podTarget("shop", "backend-1"), Port: tcp(8080),
	})

	s.ErrorIs(err, engine.ErrTargetNotFound)
}

func (s *ResolveSuite) TestForbiddenPodListIsUndetermined() {
	snap := backendShop()
	snap.Gaps = []engine.Gap{{Namespace: "shop", Kind: "Pod"}}

	verdict := s.evaluate(snap)

	s.Equal(engine.ResultUndetermined, verdict.Result)
}

func (s *ResolveSuite) TestPoliciesSeeTheTranslatedPodPort() {
	for name, tc := range map[string]struct {
		targetPort intstr.IntOrString
		allowed    int32
		want       engine.Result
	}{
		"numeric target port, policy on the pod port":     {intstr.FromInt32(8080), 8080, engine.ResultReachable},
		"numeric target port, policy on the service port": {intstr.FromInt32(8080), 80, engine.ResultNotReachable},
		"unset target port means the service port":        {intstr.IntOrString{}, 80, engine.ResultReachable},
	} {
		s.Run(name, func() {
			snap := backendShop()
			snap.Services[0].Spec.Ports[0].TargetPort = tc.targetPort
			snap.Policies = []networkingv1.NetworkPolicy{
				withIngress(
					netpol("shop", "only", map[string]string{"app": "backend"}),
					networkingv1.NetworkPolicyIngressRule{
						Ports: []networkingv1.NetworkPolicyPort{numberedPort(corev1.ProtocolTCP, tc.allowed)},
					},
				),
			}

			s.Equal(tc.want, s.evaluate(snap).Result)
		})
	}
}

func (s *ResolveSuite) TestNamedTargetPortNeedsTheSameProtocol() {
	snap := backendShop()
	snap.Services[0].Spec.Ports[0].Protocol = corev1.ProtocolUDP

	verdict, err := engine.Evaluate(snap, engine.Query{
		Source:      engine.Target{Kind: engine.KindDeployment, Namespace: "shop", Name: "frontend"},
		Destination: engine.Target{Kind: engine.KindService, Namespace: "shop", Name: "backend"},
		Port:        &engine.Port{Number: 80, Protocol: corev1.ProtocolUDP},
	})
	s.Require().NoError(err)

	s.Equal(
		engine.ResultUndetermined,
		verdict.Result,
		"the http port of the pods is TCP, so the Service has no endpoint",
	)
	s.Contains(strings.Join(verdict.Warnings, "\n"), "do not expose target port")
}

func (s *ResolveSuite) TestDifferentPodPortsBehindOneServicePort() {
	snap := backendShop()
	snap.Pods[3].Spec.Containers[0].Ports[0].ContainerPort = 9090

	verdict := s.evaluate(snap)

	s.Nil(verdict.PodPort)
	s.Contains(strings.Join(verdict.Warnings, "\n"), "maps to different pod ports")
}

func (s *ResolveSuite) TestAllPodsExcludedFallsBackToTheTemplate() {
	snap := backendShop()
	snap.Pods[0].Status.Phase = corev1.PodSucceeded
	snap.Pods[1].Status.Phase = corev1.PodFailed

	verdict := s.evaluate(snap)

	s.Equal(engine.OriginNotDeployed, verdict.Groups[0].Origin)
	s.Equal([]engine.ExcludedPod{
		{Pod: "shop/frontend-1", Reason: engine.ExcludedTerminated},
		{Pod: "shop/frontend-2", Reason: engine.ExcludedTerminated},
	}, verdict.Excluded)
}

func (s *ResolveSuite) TestHostNetworkTemplateIsExcluded() {
	snap := backendShop()
	snap.Pods = snap.Pods[2:]
	snap.Workloads[0].Template.Spec.HostNetwork = true

	verdict := s.evaluate(snap)

	s.Equal(engine.ResultUndetermined, verdict.Result)
	s.Equal([]engine.ExcludedPod{{Pod: "shop/frontend", Reason: engine.ExcludedHostNetwork}}, verdict.Excluded)
}

func (s *ResolveSuite) TestNativeSidecarPortsCount() {
	snap := backendShop()
	always := corev1.ContainerRestartPolicyAlways
	for _, i := range []int{2, 3} {
		snap.Pods[i].Spec.Containers[0].Ports = nil
		snap.Pods[i].Spec.InitContainers = []corev1.Container{
			{
				Name:          "proxy",
				RestartPolicy: &always,
				Ports:         []corev1.ContainerPort{containerPort("http", 8080, corev1.ProtocolTCP)},
			},
		}
	}

	verdict := s.evaluate(snap)

	s.Equal(engine.ResultReachable, verdict.Result)
	s.Equal(&engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP}, verdict.PodPort)
}

func (s *ResolveSuite) TestContainerPortsSplitGroups() {
	snap := backendShop()
	snap.Pods[1].Spec.Containers[0].Ports = []corev1.ContainerPort{containerPort("metrics", 9100, corev1.ProtocolTCP)}

	verdict := s.evaluate(snap)

	s.Len(verdict.Groups, 3)
}

func (s *ResolveSuite) TestSameWorkloadOnBothSidesKeepsTwoGroups() {
	verdict, err := engine.Evaluate(backendShop(), engine.Query{
		Source:      engine.Target{Kind: engine.KindDeployment, Namespace: "shop", Name: "frontend"},
		Destination: podTarget("shop", "frontend-1"),
		Port:        tcp(8080),
	})
	s.Require().NoError(err)

	s.Require().Len(verdict.Groups, 2)
	s.Equal("source:shop/frontend-1", verdict.Groups[0].ID)
	s.Len(verdict.Groups[0].Pods, 2)
	s.Equal("destination:shop/frontend-1", verdict.Groups[1].ID)
	s.Len(verdict.Groups[1].Pods, 1)
}

func (s *ResolveSuite) TestForbiddenPodListOnTheSourceSideOnly() {
	snap := backendShop()
	snap.Namespaces = append(snap.Namespaces, namespace("web", nil))
	snap.Workloads[0].Namespace = "web"
	snap.Gaps = []engine.Gap{{Namespace: "web", Kind: "Pod"}}

	verdict, err := engine.Evaluate(snap, engine.Query{
		Source:      engine.Target{Kind: engine.KindDeployment, Namespace: "web", Name: "frontend"},
		Destination: engine.Target{Kind: engine.KindService, Namespace: "shop", Name: "backend"},
		Port:        tcp(80),
	})
	s.Require().NoError(err)

	s.Equal(engine.ResultUndetermined, verdict.Result)
	s.Contains(verdict.Summary, "the pods in namespace web could not be read")
}
