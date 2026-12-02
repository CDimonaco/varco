package kube_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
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
	s.Len(c.Calls(), 9, "namespace, pods and policies of web, the deployment, and the cluster-scoped policy reads")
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

const (
	cnpV1beta1  = "clusternetworkpolicies.v1beta1.policy.networking.k8s.io"
	cnpV1alpha2 = "clusternetworkpolicies.v1alpha2.policy.networking.k8s.io"
	cnpAny      = "clusternetworkpolicies.policy.networking.k8s.io"
	anp         = "adminnetworkpolicies.v1alpha1.policy.networking.k8s.io"
	banp        = "baselineadminnetworkpolicies.v1alpha1.policy.networking.k8s.io"
)

// cnpObject is a ClusterNetworkPolicy as kubectl prints it, at apiVersion.
func cnpObject(apiVersion, name string) json.RawMessage {
	return json.RawMessage(`{"apiVersion": "policy.networking.k8s.io/` + apiVersion + `",
		"kind": "ClusterNetworkPolicy", "metadata": {"name": "` + name + `"},
		"spec": {"tier": "Admin", "priority": 10, "subject": {"namespaces": {}},
			"ingress": [{"name": "deny-all", "action": "Deny", "from": [{"namespaces": {}}]}]}}`)
}

func (s *ReadSuite) TestClusterNetworkPolicies() {
	s.Run("read as v1beta1", func() {
		c := cluster()
		c.Objects[cnpV1beta1] = map[string][]any{"": {cnpObject("v1beta1", "guard")}}

		snap := s.read(c)

		s.Require().Len(snap.ClusterPolicies, 1)
		s.Equal("guard", snap.ClusterPolicies[0].Name)
		s.Len(snap.ClusterPolicies[0].Spec.Ingress, 1)
		s.Empty(snap.Gaps)
	})
	s.Run("read as v1alpha2 when v1beta1 is not served", func() {
		c := cluster()
		c.Objects[cnpV1alpha2] = map[string][]any{"": {cnpObject("v1alpha2", "older")}}

		snap := s.read(c)

		s.Require().Len(snap.ClusterPolicies, 1)
		s.Equal("older", snap.ClusterPolicies[0].Name)
	})
	s.Run("an API that is not installed changes nothing", func() {
		snap := s.read(cluster())

		s.Empty(snap.ClusterPolicies)
		s.Empty(snap.LegacyAdminPolicies)
		s.Empty(snap.Gaps)
		s.Empty(snap.Unsupported)
	})
	s.Run("a forbidden list is a gap", func() {
		c := cluster()
		c.Objects[cnpV1beta1] = map[string][]any{}
		c.Forbidden = []string{cnpV1beta1 + " "}

		snap := s.read(c)

		s.Equal([]engine.Gap{{Kind: "ClusterNetworkPolicy"}}, snap.Gaps)
	})
	s.Run("an unknown field is kept and unsupported", func() {
		c := cluster()
		c.Objects[cnpV1beta1] = map[string][]any{"": {json.RawMessage(`{"metadata": {"name": "future"},
			"spec": {"tier": "Admin", "priority": 1, "subject": {"namespaces": {}},
				"egress": [{"action": "Deny", "to": [{"satellites": {}}]}]}}`)}}

		snap := s.read(c)

		s.Len(snap.ClusterPolicies, 1)
		s.Equal(
			[]engine.UnsupportedPolicy{{Name: "future", Field: "spec.egress[0].to[0].satellites"}},
			snap.Unsupported,
		)
	})
	s.Run("the earlier API is detected", func() {
		c := cluster()
		c.Objects[anp] = map[string][]any{"": {json.RawMessage(`{"metadata": {"name": "old-guard"}}`)}}
		c.Objects[banp] = map[string][]any{"": {json.RawMessage(`{"metadata": {"name": "default"}}`)}}

		snap := s.read(c)

		s.Equal(
			[]string{"AdminNetworkPolicy/old-guard", "BaselineAdminNetworkPolicy/default"},
			snap.LegacyAdminPolicies,
		)
	})
	s.Run("a NotFound list is settled by discovery", s.staleDiscoveryCache)
	s.Run("a forbidden list of the earlier API is a gap", func() {
		c := cluster()
		c.Objects[anp] = map[string][]any{}
		c.Forbidden = []string{anp + " "}

		snap := s.read(c)

		s.Equal([]engine.Gap{{Kind: "AdminNetworkPolicy"}}, snap.Gaps)
	})
	s.Run("v1beta1 wins when both versions are served", func() {
		c := cluster()
		c.Objects[cnpV1beta1] = map[string][]any{"": {cnpObject("v1beta1", "new")}}
		c.Objects[cnpV1alpha2] = map[string][]any{"": {cnpObject("v1alpha2", "old")}}

		snap := s.read(c)

		s.Require().Len(snap.ClusterPolicies, 1)
		s.Equal("new", snap.ClusterPolicies[0].Name)
	})
	s.Run("an API served in a version varco cannot read is a gap", func() {
		c := cluster()
		c.Objects[cnpAny] = map[string][]any{"": {cnpObject("v1", "future")}}

		snap := s.read(c)

		s.Empty(snap.ClusterPolicies)
		s.Equal([]engine.Gap{{Kind: "ClusterNetworkPolicy"}}, snap.Gaps)
	})
	s.Run("a required resource type that is not served is an error", func() {
		c := cluster()
		run := func(ctx context.Context, args []string) ([]byte, []byte, error) {
			if slices.Contains(args, "networkpolicies") {
				return nil, []byte(`error: the server doesn't have a resource type "networkpolicies"`),
					errors.New("exit status 1")
			}

			return c.Run(ctx, args)
		}

		_, err := kube.Read(s.T().Context(), run, flags, engine.Context{}, targets()...)

		s.Require().ErrorIs(err, kube.ErrKubectl)
	})
	s.Run("a forbidden v1alpha2 fallback is a gap", func() {
		c := cluster()
		c.Objects[cnpV1alpha2] = map[string][]any{}
		c.Forbidden = []string{cnpV1alpha2 + " "}

		snap := s.read(c)

		s.Equal([]engine.Gap{{Kind: "ClusterNetworkPolicy"}}, snap.Gaps)
	})
	s.Run("a forbidden list of earlier baseline policies is a gap", func() {
		c := cluster()
		c.Objects[banp] = map[string][]any{}
		c.Forbidden = []string{banp + " "}

		snap := s.read(c)

		s.Equal([]engine.Gap{{Kind: "BaselineAdminNetworkPolicy"}}, snap.Gaps)
	})
	s.Run("every earlier policy is named", func() {
		c := cluster()
		c.Objects[anp] = map[string][]any{"": {
			json.RawMessage(`{"metadata": {"name": "a"}}`), json.RawMessage(`{"metadata": {"name": "b"}}`),
		}}

		snap := s.read(c)

		s.Equal([]string{"AdminNetworkPolicy/a", "AdminNetworkPolicy/b"}, snap.LegacyAdminPolicies)
	})
	s.Run("a malformed ClusterNetworkPolicy is an error", func() {
		c := cluster()
		c.Objects[cnpV1beta1] = map[string][]any{"": {json.RawMessage(`{"metadata": {"name": "x"},
			"spec": {"tier": "Admin", "priority": "high"}}`)}}

		_, err := kube.Read(s.T().Context(), c.Run, flags, engine.Context{}, targets()...)

		s.Require().ErrorIs(err, kube.ErrKubectl)
	})
	for _, resource := range []string{cnpV1beta1, anp, banp} {
		s.Run("any other failure of "+resource+" is an error", func() {
			c := cluster()
			run := func(ctx context.Context, args []string) ([]byte, []byte, error) {
				if slices.Contains(args, resource) {
					return nil, []byte("Error from server (InternalError): etcdserver: request timed out"),
						errors.New("exit status 1")
				}

				return c.Run(ctx, args)
			}

			_, err := kube.Read(s.T().Context(), run, flags, engine.Context{}, targets()...)

			s.Require().ErrorIs(err, kube.ErrKubectl, "a failed read must not look like a cluster without the API")
		})
		s.Run("malformed output of "+resource+" is an error", func() {
			c := cluster()
			run := func(ctx context.Context, args []string) ([]byte, []byte, error) {
				if slices.Contains(args, resource) {
					return []byte("not json"), nil, nil
				}

				return c.Run(ctx, args)
			}

			_, err := kube.Read(s.T().Context(), run, flags, engine.Context{}, targets()...)

			s.Require().ErrorIs(err, kube.ErrKubectl)
		})
	}
	s.Run("the cluster-scoped reads are lists without namespace", func() {
		c := cluster()
		s.read(c)

		var cluster [][]string
		for _, call := range c.Calls() {
			if strings.HasSuffix(call[len(flags)+1], ".policy.networking.k8s.io") {
				cluster = append(cluster, call[len(flags):])
			}
		}
		s.ElementsMatch([][]string{
			{"get", cnpV1beta1, "-o", "json"}, {"get", cnpV1alpha2, "-o", "json"}, {"get", cnpAny, "-o", "json"},
			{"get", anp, "-o", "json"}, {"get", banp, "-o", "json"},
		}, cluster)
	})
}

// staleDiscoveryCache covers the lists that answer NotFound because kubectl's discovery cache
// still names a resource the API server no longer serves at that version. varco asks the API
// server's discovery directly, which kubectl does not cache for a raw request.
func (s *ReadSuite) staleDiscoveryCache() {
	const group = "/apis/policy.networking.k8s.io"
	cases := []struct {
		name string
		// served are the resources kubectl lists, the others answer NotFound; discovery maps a raw
		// path to its body, a missing path answers NotFound.
		served    []string
		discovery map[string]string
		wantGaps  []engine.Gap
		wantErr   bool
	}{
		{name: "group removed: not installed"},
		{
			name: "moved to a version varco cannot read: gap",
			discovery: map[string]string{
				group:         groupVersions("v1"),
				group + "/v1": apiResources("clusternetworkpolicies"),
			},
			wantGaps: []engine.Gap{{Kind: "ClusterNetworkPolicy"}},
		},
		{
			name:   "other resources of the group still served: not installed",
			served: []string{cnpV1beta1},
			discovery: map[string]string{
				group: groupVersions("v1beta1"), group + "/v1beta1": apiResources("clusternetworkpolicies"),
			},
		},
		{
			name:   "only the fallback version still served: read as v1alpha2",
			served: []string{cnpV1alpha2},
			discovery: map[string]string{
				group: groupVersions("v1alpha2"), group + "/v1alpha2": apiResources("clusternetworkpolicies"),
			},
		},
		{
			name: "both readable versions stale, discovery lists v1alpha2: error",
			discovery: map[string]string{
				group:               groupVersions("v1alpha2"),
				group + "/v1alpha2": apiResources("clusternetworkpolicies"),
			},
			wantErr: true,
		},
		{name: "group discovery fails: error", discovery: map[string]string{group: "not json"}, wantErr: true},
		{
			name:      "version discovery fails: error",
			discovery: map[string]string{group: groupVersions("v1"), group + "/v1": "not json"},
			wantErr:   true,
		},
		{
			name: "discovery lists what the list did not find: error",
			discovery: map[string]string{
				group:              groupVersions("v1beta1"),
				group + "/v1beta1": apiResources("clusternetworkpolicies"),
			},
			wantErr: true,
		},
	}
	for _, tc := range cases {
		s.Run(tc.name, func() {
			snap, err := kube.Read(s.T().Context(), staleCacheRunner(tc.served, tc.discovery), flags, engine.Context{},
				targets()...)

			if tc.wantErr {
				s.Require().ErrorIs(err, kube.ErrKubectl)

				return
			}
			s.Require().NoError(err)
			s.Empty(snap.ClusterPolicies)
			s.Equal(tc.wantGaps, snap.Gaps)
		})
	}
}

// staleCacheRunner runs kubectl on a cluster where the Network Policy API resources other than
// served answer NotFound, as with a stale discovery cache, and a raw request answers discovery's
// body for its path, or NotFound.
func staleCacheRunner(served []string, discovery map[string]string) kube.Runner {
	c := cluster()
	for _, r := range served {
		c.Objects[r] = map[string][]any{}
	}
	notFound := []byte("Error from server (NotFound): the server could not find the requested resource")

	return func(ctx context.Context, args []string) ([]byte, []byte, error) {
		if i := slices.Index(args, "--raw"); i >= 0 {
			if body, ok := discovery[args[i+1]]; ok {
				return []byte(body), nil, nil
			}

			return nil, notFound, errors.New("exit status 1")
		}
		for _, a := range args {
			if strings.HasSuffix(a, "policy.networking.k8s.io") && !slices.Contains(served, a) {
				return nil, notFound, errors.New("exit status 1")
			}
		}

		return c.Run(ctx, args)
	}
}

// groupVersions is the discovery document of the policy.networking.k8s.io group serving versions.
func groupVersions(versions ...string) string {
	var vs []string
	for _, v := range versions {
		vs = append(vs, fmt.Sprintf(`{"groupVersion": "policy.networking.k8s.io/%s", "version": %q}`, v, v))
	}

	return `{"kind": "APIGroup", "name": "policy.networking.k8s.io", "versions": [` + strings.Join(vs, ",") + `]}`
}

// apiResources is the discovery document of a group version serving the named resources.
func apiResources(names ...string) string {
	var rs []string
	for _, n := range names {
		rs = append(rs, fmt.Sprintf(`{"name": %q}`, n))
	}

	return `{"kind": "APIResourceList", "resources": [` + strings.Join(rs, ",") + `]}`
}
