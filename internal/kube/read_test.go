package kube_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/stretchr/testify/suite"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/CDimonaco/varco/internal/kube"
	"github.com/CDimonaco/varco/internal/kube/kubetest"
	"github.com/CDimonaco/varco/pkg/engine"
)

type ReadSuite struct {
	suite.Suite
}

func TestReadSuite(t *testing.T) {
	t.Parallel()
	suite.Run(t, new(ReadSuite))
}

// cluster has a web and a shop namespace, plus an "other" namespace varco must never read.
func cluster() *kubetest.Cluster {
	labels := map[string]string{"app": "frontend"}

	return &kubetest.Cluster{
		Context: "kind-dev", Cluster: "kind-dev-cluster", Namespace: "web",
		Objects: map[string]map[string][]any{
			"namespaces": {"": {
				corev1.Namespace{Name: "web"},
				corev1.Namespace{
					Name: "shop", Labels: map[string]string{"team": "shop"},
				},
				corev1.Namespace{Name: "other"},
			}},
			"pods": {
				"web": {
					corev1.Pod{Namespace: "web", Name: "frontend-1", Labels: labels},
				},
				"shop": {corev1.Pod{Namespace: "shop", Name: "backend-1"}},
			},
			"networkpolicies": {
				"shop": {networkingv1.NetworkPolicy{Namespace: "shop", Name: "deny"}},
			},
			"deployments": {"web": {appsv1.Deployment{
				Namespace: "web", Name: "frontend",
				Spec: appsv1.DeploymentSpec{
					Selector: &metav1.LabelSelector{MatchLabels: labels},
					Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}},
				},
			}}},
			"services": {"shop": {corev1.Service{
				Namespace: "shop", Name: "backend",
				Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "backend"}},
			}}},
		},
	}
}

var flags = []string{"--context=kind-dev", "--as=tester"} //nolint:gochecknoglobals // test fixture

func targets() []engine.Target {
	return []engine.Target{
		{Kind: engine.KindDeployment, Namespace: "web", Name: "frontend"},
		{Kind: engine.KindService, Namespace: "shop", Name: "backend"},
	}
}

func (s *ReadSuite) read(c *kubetest.Cluster) engine.Snapshot {
	kctx, err := kube.CurrentContext(s.T().Context(), c.Run, flags)
	s.Require().NoError(err)
	snap, err := kube.Read(s.T().Context(), c.Run, flags, kctx, targets()...)
	s.Require().NoError(err)

	return snap
}

func (s *ReadSuite) TestContextComesFromKubeconfig() {
	kctx, err := kube.CurrentContext(s.T().Context(), cluster().Run, flags)

	s.Require().NoError(err)
	s.Equal(engine.Context{Name: "kind-dev", Cluster: "kind-dev-cluster", Namespace: "web"}, kctx)
}

func (s *ReadSuite) TestEmptyContextNamespaceMeansDefault() {
	c := cluster()
	c.Namespace = ""

	kctx, err := kube.CurrentContext(s.T().Context(), c.Run, flags)

	s.Require().NoError(err)
	s.Equal("default", kctx.Namespace)
}

func (s *ReadSuite) TestReadsTheTwoNamespacesAndTheTargets() {
	snap := s.read(cluster())

	s.Len(snap.Namespaces, 2)
	s.Len(snap.Pods, 2)
	s.Len(snap.Policies, 1)
	s.Len(snap.Services, 1)
	s.Require().Len(snap.Workloads, 1)
	s.Equal(engine.Workload{
		Kind: engine.KindDeployment, Namespace: "web", Name: "frontend",
		Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "frontend"}},
		Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "frontend"}}},
	}, snap.Workloads[0])
	s.Empty(snap.Gaps)
}

func (s *ReadSuite) TestOnlyReadVerbsAndUnchangedFlags() {
	c := cluster()
	s.read(c)

	for _, call := range c.Calls() {
		s.Require().GreaterOrEqual(len(call), 3)
		s.Equal(flags, call[:len(flags)], "connection flags come first, unchanged")
		verb := call[len(flags)]
		s.Contains([]string{"get", "config"}, verb, "only reads: %v", call)
		if verb == "config" {
			s.Equal([]string{"config", "view", "--minify", "-o", "json"}, call[len(flags):])
		}
	}
}

func (s *ReadSuite) TestNeverReadsOtherNamespaces() {
	c := cluster()
	s.read(c)

	for _, call := range c.Calls() {
		for i, a := range call {
			if a == "-n" {
				s.Contains([]string{"web", "shop"}, call[i+1])
			}
			s.NotEqual("other", a)
		}
		s.NotContains(call, "--all-namespaces")
		s.NotContains(call, "-A")
	}
}

func (s *ReadSuite) TestForbiddenReadsBecomeGaps() {
	c := cluster()
	c.Forbidden = []string{"networkpolicies shop", "pods web", "namespaces "}

	snap := s.read(c)

	s.ElementsMatch([]engine.Gap{
		{Namespace: "shop", Kind: "NetworkPolicy"},
		{Namespace: "web", Kind: "Pod"},
		{Kind: "Namespace", Name: "shop"},
		{Kind: "Namespace", Name: "web"},
	}, snap.Gaps)
	s.Empty(snap.Policies)
}

func (s *ReadSuite) TestMissingTargetIsNotAnError() {
	c := cluster()
	delete(c.Objects, "services")

	snap := s.read(c)

	s.Empty(snap.Services, "the engine reports the missing target")
}

func (s *ReadSuite) TestOtherFailuresAreErrors() {
	c := cluster()
	c.Fail = "The connection to the server localhost:8080 was refused"

	_, err := kube.CurrentContext(s.T().Context(), c.Run, flags)

	s.Require().ErrorIs(err, kube.ErrKubectl)
	s.Contains(err.Error(), "connection to the server")
}

func (s *ReadSuite) TestUnknownPolicyFieldIsUnsupported() {
	c := cluster()
	c.Objects["networkpolicies"]["shop"] = []any{json.RawMessage(`{
		"metadata": {"namespace": "shop", "name": "future"},
		"spec": {"podSelector": {}, "ingress": [{"from": [{"newPeer": {"x": 1}}]}]}
	}`)}

	snap := s.read(c)

	s.Equal([]engine.UnsupportedPolicy{{Namespace: "shop", Name: "future", Field: "spec.ingress[0].from[0].newPeer"}},
		snap.Unsupported)
	s.Len(snap.Policies, 1, "the policy still counts for isolation")
}

func (s *ReadSuite) TestNotFoundOnAListFails() {
	c := cluster()
	run := func(ctx context.Context, args []string) ([]byte, []byte, error) {
		if slices.Contains(args, "networkpolicies") {
			return nil, []byte("Error from server (NotFound): the server could not find the requested resource"),
				errors.New("exit status 1")
		}

		return c.Run(ctx, args)
	}

	_, err := kube.Read(s.T().Context(), run, flags, engine.Context{}, targets()...)

	s.Require().ErrorIs(err, kube.ErrKubectl, "an API that is not served must not look like an open namespace")
}

func (s *ReadSuite) TestOtherReadFailuresAreErrors() {
	c := cluster()
	run := func(ctx context.Context, args []string) ([]byte, []byte, error) {
		if slices.Contains(args, "pods") {
			return nil, []byte("Unable to connect to the server: dial tcp: i/o timeout"), errors.New("exit status 1")
		}

		return c.Run(ctx, args)
	}

	_, err := kube.Read(s.T().Context(), run, flags, engine.Context{}, targets()...)

	s.Require().ErrorIs(err, kube.ErrKubectl)
	s.Contains(err.Error(), "i/o timeout")
}

func (s *ReadSuite) TestMalformedOutputIsAnError() {
	for _, resource := range []string{"pods", "namespaces", "networkpolicies"} {
		s.Run(resource, func() {
			c := cluster()
			run := func(ctx context.Context, args []string) ([]byte, []byte, error) {
				if slices.Contains(args, resource) {
					return []byte("{"), nil, nil
				}

				return c.Run(ctx, args)
			}

			_, err := kube.Read(s.T().Context(), run, flags, engine.Context{}, targets()...)

			s.Require().ErrorIs(err, kube.ErrKubectl)
			s.Contains(err.Error(), "decode")
		})
	}
}

func (s *ReadSuite) TestInvalidNamesAreRejectedBeforeAnyCall() {
	for name, t := range map[string]engine.Target{
		"flag as name":      {Kind: engine.KindDeployment, Namespace: "web", Name: "-A"},
		"flag with value":   {Kind: engine.KindDeployment, Namespace: "web", Name: "--server=https://example.com"},
		"flag as namespace": {Kind: engine.KindDeployment, Namespace: "--all-namespaces", Name: "frontend"},
	} {
		s.Run(name, func() {
			c := cluster()

			_, err := kube.Read(s.T().Context(), c.Run, flags, engine.Context{}, t)

			s.Require().ErrorIs(err, kube.ErrInvalidName)
			s.Empty(c.Calls())
		})
	}
}

func (s *ReadSuite) TestExternalTargetsReadNothing() {
	c := cluster()

	_, err := kube.Read(s.T().Context(), c.Run, flags, engine.Context{},
		engine.Target{Kind: engine.KindDeployment, Namespace: "web", Name: "frontend"},
		engine.Target{Kind: engine.KindExternal, CIDR: netip.MustParsePrefix("203.0.113.7/32")})
	s.Require().NoError(err)

	for _, call := range c.Calls() {
		s.NotContains(call, "")
	}
	s.Len(c.Calls(), 4, "namespace, pods and policies of web, plus the deployment")
}

func (s *ReadSuite) TestEveryWorkloadKindIsReadWithItsResource() {
	for _, tc := range []struct {
		kind     engine.TargetKind
		resource string
	}{
		{engine.KindStatefulSet, "statefulsets"}, {engine.KindDaemonSet, "daemonsets"},
		{engine.KindReplicaSet, "replicasets"}, {engine.KindJob, "jobs"},
	} {
		kind, resource := tc.kind, tc.resource
		s.Run(string(kind), func() {
			c := cluster()
			c.Objects[resource] = map[string][]any{"web": {appsv1.StatefulSet{
				Namespace: "web", Name: "worker",
				Spec: appsv1.StatefulSetSpec{Selector: &metav1.LabelSelector{}},
			}}}

			snap, err := kube.Read(s.T().Context(), c.Run, flags, engine.Context{},
				engine.Target{Kind: kind, Namespace: "web", Name: "worker"})
			s.Require().NoError(err)

			s.Require().Len(snap.Workloads, 1)
			s.Equal(kind, snap.Workloads[0].Kind)
		})
	}
}

func (s *ReadSuite) TestClusterFlagsOverrideTheShownCluster() {
	for flag, want := range map[string]string{
		"--cluster=other":           "other",
		"--server=https://10.0.0.1": "https://10.0.0.1",
	} {
		kctx, err := kube.CurrentContext(s.T().Context(), cluster().Run, []string{flag})
		s.Require().NoError(err)
		s.Equal(want, kctx.Cluster)
	}
}

func (s *ReadSuite) TestWithoutAKubeconfigContext() {
	run := func(context.Context, []string) ([]byte, []byte, error) {
		return nil, []byte("error: current-context must exist in order to minify"), errors.New("exit status 1")
	}

	kctx, err := kube.CurrentContext(s.T().Context(), run, []string{"--server=https://10.0.0.1", "--token=secret"})

	s.Require().NoError(err)
	s.Equal(engine.Context{Name: "(none)", Cluster: "https://10.0.0.1", Namespace: "default"}, kctx)
}
