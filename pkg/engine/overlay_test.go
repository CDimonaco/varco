package engine_test

import (
	"testing"

	"github.com/stretchr/testify/suite"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/CDimonaco/varco/pkg/engine"
)

type OverlaySuite struct {
	suite.Suite
}

func TestOverlaySuite(t *testing.T) {
	t.Parallel()
	suite.Run(t, new(OverlaySuite))
}

// overlaySnapshot is twoNamespaces with "shop" as the context namespace and a backend Deployment
// over the running backend pod.
func overlaySnapshot(policies ...networkingv1.NetworkPolicy) engine.Snapshot {
	snap := twoNamespaces(policies...)
	snap.Context.Namespace = "shop"
	snap.Workloads = []engine.Workload{deployment("shop", "backend", map[string]string{"app": "backend"})}

	return snap
}

func backendDeployment() engine.Target {
	return engine.Target{Kind: engine.KindDeployment, Namespace: "shop", Name: "backend"}
}

// compare evaluates q before and after o, on 8080/TCP.
func (s *OverlaySuite) compare(snap engine.Snapshot, o engine.Overlay, src, dst engine.Target) engine.Comparison {
	q := engine.Query{Source: src, Destination: dst, Port: tcp(8080)}
	before, err := engine.Evaluate(snap, q)
	s.Require().NoError(err)
	modified, err := engine.ApplyOverlay(snap, o)
	s.Require().NoError(err)
	after, err := engine.Evaluate(modified, q)
	s.Require().NoError(err)

	return engine.Compare(before, after)
}

// Overlay policies replace the cluster policy
// with the same namespace and name or are added, the later duplicate wins, a policy without
// namespace takes the context namespace, and removed policies are left out.
func (s *OverlaySuite) TestPolicies() {
	deny := withIngress(netpol("shop", "deny", nil))
	allow := withIngress(netpol("shop", "deny", nil), networkingv1.NetworkPolicyIngressRule{})
	unnamespaced := withIngress(netpol("", "deny", nil))

	for name, tc := range map[string]struct {
		cluster []networkingv1.NetworkPolicy
		overlay engine.Overlay
		before  engine.Result
		after   engine.Result
	}{
		"replace":                    {[]networkingv1.NetworkPolicy{deny}, engine.Overlay{Policies: []networkingv1.NetworkPolicy{allow}}, engine.ResultNotReachable, engine.ResultReachable},
		"add":                        {nil, engine.Overlay{Policies: []networkingv1.NetworkPolicy{deny}}, engine.ResultReachable, engine.ResultNotReachable},
		"later duplicate wins":       {nil, engine.Overlay{Policies: []networkingv1.NetworkPolicy{deny, allow}}, engine.ResultReachable, engine.ResultReachable},
		"later duplicate wins, deny": {nil, engine.Overlay{Policies: []networkingv1.NetworkPolicy{allow, deny}}, engine.ResultReachable, engine.ResultNotReachable},
		"remove an overlay policy":   {nil, engine.Overlay{Policies: []networkingv1.NetworkPolicy{deny}, Removed: []string{"shop/deny"}}, engine.ResultReachable, engine.ResultReachable},
		"context namespace":          {nil, engine.Overlay{Policies: []networkingv1.NetworkPolicy{unnamespaced}}, engine.ResultReachable, engine.ResultNotReachable},
		"context namespace replaces": {[]networkingv1.NetworkPolicy{allow}, engine.Overlay{Policies: []networkingv1.NetworkPolicy{unnamespaced}}, engine.ResultReachable, engine.ResultNotReachable},
		"removed":                    {[]networkingv1.NetworkPolicy{deny}, engine.Overlay{Removed: []string{"shop/deny"}}, engine.ResultNotReachable, engine.ResultReachable},
	} {
		s.Run(name, func() {
			cmp := s.compare(
				overlaySnapshot(tc.cluster...),
				tc.overlay,
				podTarget("web", "frontend"),
				podTarget("shop", "backend"),
			)

			s.Equal(tc.before, cmp.Before.Result)
			s.Equal(tc.after, cmp.After.Result)
		})
	}
}

func (s *OverlaySuite) TestRemovingAnUnknownPolicyIsAnError() {
	_, err := engine.ApplyOverlay(overlaySnapshot(), engine.Overlay{Removed: []string{"shop/nope"}})

	s.Require().ErrorIs(err, engine.ErrPolicyNotFound)
	s.ErrorContains(err, "shop/nope")
}

// An overlay workload is evaluated on one pod
// built from its template, after rollout when it exists and not deployed when it does not.
func (s *OverlaySuite) TestWorkloads() {
	rollout := deployment("shop", "backend", map[string]string{"app": "backend", "track": "stable"})
	rollout.Selector.MatchLabels = map[string]string{"app": "backend"}
	brandNew := deployment("shop", "api", map[string]string{"app": "api"})

	s.Run("existing workload rolls out", func() {
		snap := overlaySnapshot(withIngress(netpol("shop", "stable-deny", map[string]string{"track": "stable"})))
		cmp := s.compare(snap, engine.Overlay{Workloads: []engine.Workload{rollout}},
			podTarget("web", "frontend"), backendDeployment())

		s.Equal(engine.ResultReachable, cmp.Before.Result)
		s.Equal(engine.OriginRunning, cmp.Before.Groups[1].Origin)
		s.Equal(engine.ResultNotReachable, cmp.After.Result)
		s.Equal(engine.OriginAfterRollout, cmp.After.Groups[1].Origin)
		s.Equal(map[string]string{"app": "backend", "track": "stable"}, cmp.After.Groups[1].Labels)
	})
	s.Run("new workload is not deployed", func() {
		modified, err := engine.ApplyOverlay(overlaySnapshot(), engine.Overlay{Workloads: []engine.Workload{brandNew}})
		s.Require().NoError(err)
		after, err := engine.Evaluate(modified, engine.Query{
			Source:      podTarget("web", "frontend"),
			Destination: engine.Target{Kind: engine.KindDeployment, Namespace: "shop", Name: "api"},
			Port:        tcp(8080),
		})
		s.Require().NoError(err)

		s.Equal(engine.ResultReachable, after.Result)
		s.Equal(engine.OriginNotDeployed, after.Groups[1].Origin)
	})
}

// An overlay Namespace and its labels, the name label included, are what
// namespace selectors see.
func (s *OverlaySuite) TestNamespaceLabels() {
	fromTeam := withIngress(netpol("shop", "from-team", nil), fromPeers(nsPeer(map[string]string{"team": "front"})))
	fromName := withIngress(netpol("shop", "from-name", nil), fromPeers(nsPeer(map[string]string{nameLabel: "web"})))
	relabel := engine.Overlay{Namespaces: []corev1.Namespace{namespace("web", map[string]string{"team": "front"})}}

	s.Run("new labels", func() {
		cmp := s.compare(overlaySnapshot(fromTeam), relabel, podTarget("web", "frontend"), podTarget("shop", "backend"))

		s.Equal(engine.ResultNotReachable, cmp.Before.Result)
		s.Equal(engine.ResultReachable, cmp.After.Result)
	})
	s.Run("name label kept", func() {
		cmp := s.compare(overlaySnapshot(fromName), relabel, podTarget("web", "frontend"), podTarget("shop", "backend"))

		s.Equal(engine.ResultReachable, cmp.After.Result)
	})
}

// A policy the overlay replaces or removes takes its unsupported fields with it, and the overlay
// brings its own.
func (s *OverlaySuite) TestUnsupportedFollowsThePolicy() {
	future := withIngress(netpol("shop", "future", nil), networkingv1.NetworkPolicyIngressRule{})
	snap := overlaySnapshot(future)
	snap.Unsupported = []engine.UnsupportedPolicy{{Namespace: "shop", Name: "future", Field: "spec.ingress[0].newPeer"}}

	cmp := s.compare(snap, engine.Overlay{Policies: []networkingv1.NetworkPolicy{future}},
		podTarget("web", "frontend"), podTarget("shop", "backend"))
	s.Equal(engine.ResultUndetermined, cmp.Before.Result)
	s.Equal(engine.ResultReachable, cmp.After.Result)

	brought := engine.Overlay{
		Policies:    []networkingv1.NetworkPolicy{future},
		Unsupported: []engine.UnsupportedPolicy{{Namespace: "shop", Name: "future", Field: "spec.ingress[0].newPeer"}},
	}
	cmp = s.compare(overlaySnapshot(), brought, podTarget("web", "frontend"), podTarget("shop", "backend"))
	s.Equal(engine.ResultUndetermined, cmp.After.Result)
}

// ApplyOverlay is pure: the snapshot it is given is left as it was.
func (s *OverlaySuite) TestSnapshotIsNotModified() {
	deny := withIngress(netpol("shop", "deny", nil))
	snap := overlaySnapshot(deny)
	snap.Unsupported = []engine.UnsupportedPolicy{{Namespace: "shop", Name: "deny", Field: "x"}}
	keep := overlaySnapshot(deny)
	keep.Unsupported = []engine.UnsupportedPolicy{{Namespace: "shop", Name: "deny", Field: "x"}}

	_, err := engine.ApplyOverlay(snap, engine.Overlay{
		Policies: []networkingv1.NetworkPolicy{
			withIngress(netpol("shop", "deny", nil), networkingv1.NetworkPolicyIngressRule{}),
		},
		Workloads:  []engine.Workload{deployment("shop", "backend", map[string]string{"app": "other"})},
		Namespaces: []corev1.Namespace{namespace("shop", map[string]string{"x": "y"})},
	})
	s.Require().NoError(err)

	s.Equal(keep, snap)
}

// Data model, Comparison: Changed lists the pairs whose result or allowed ports differ, and a
// pair present on one side only.
func (s *OverlaySuite) TestChanged() {
	deny := withIngress(netpol("shop", "deny", nil))
	pair := engine.PairKey{Source: "source:web/frontend", Destination: "destination:shop/backend"}

	changed := s.compare(overlaySnapshot(), engine.Overlay{Policies: []networkingv1.NetworkPolicy{deny}},
		podTarget("web", "frontend"), podTarget("shop", "backend"))
	s.Equal([]engine.PairKey{pair}, changed.Changed)

	same := s.compare(overlaySnapshot(), engine.Overlay{Namespaces: []corev1.Namespace{namespace("web", nil)}},
		podTarget("web", "frontend"), podTarget("shop", "backend"))
	s.Empty(same.Changed)

	// The running pod and the template pod have different names, so the pair keys differ too.
	running := overlaySnapshot()
	running.Pods[1].Name = "backend-7c9f"
	regrouped := s.compare(running, engine.Overlay{Workloads: []engine.Workload{deployment("shop", "backend",
		map[string]string{"app": "backend"})}}, podTarget("web", "frontend"), backendDeployment())
	s.Equal([]engine.PairKey{
		pair,
		{Source: "source:web/frontend", Destination: "destination:shop/backend-7c9f"},
	}, regrouped.Changed)
}

// A source whose namespace cannot be read can be described in the overlay. Its pod
// comes from the template, its egress side stays unknown, and the verdict names the namespace.
func (s *OverlaySuite) TestUnreadableSourceDescribedInTheOverlay() {
	snap := overlaySnapshot()
	snap.Pods = snap.Pods[1:]
	snap.Gaps = []engine.Gap{{Namespace: "web", Kind: "Pod"}, {Namespace: "web", Kind: "NetworkPolicy"}}
	modified, err := engine.ApplyOverlay(snap, engine.Overlay{
		Workloads: []engine.Workload{deployment("web", "frontend", map[string]string{"app": "frontend"})},
	})
	s.Require().NoError(err)

	verdict, err := engine.Evaluate(modified, engine.Query{
		Source:      engine.Target{Kind: engine.KindDeployment, Namespace: "web", Name: "frontend"},
		Destination: podTarget("shop", "backend"),
		Port:        tcp(8080),
	})
	s.Require().NoError(err)

	s.Equal(engine.ResultUndetermined, verdict.Result)
	s.Equal(engine.OriginNotDeployed, verdict.Groups[0].Origin)
	s.Equal(engine.SideUnknown, verdict.Pairs[0].Egress.State)
	s.Contains(verdict.Summary, "web")
}

// A rollout replaces the running pods for every target that selects them, so a
// Service in front of the workload sees the template pod too, and a Service in front of a new
// workload sees its template pod.
func (s *OverlaySuite) TestServiceInFrontOfAnOverlayWorkload() {
	http := func(port int32) corev1.ContainerPort { return containerPort("http", port, corev1.ProtocolTCP) }
	only8080 := withIngress(netpol("shop", "only-8080", nil),
		networkingv1.NetworkPolicyIngressRule{Ports: []networkingv1.NetworkPolicyPort{intPort(8080)}})
	service := corev1.Service{Namespace: "shop", Name: "backend", Spec: corev1.ServiceSpec{
		Selector: map[string]string{"app": "backend"},
		Ports:    []corev1.ServicePort{{Port: 80, Protocol: corev1.ProtocolTCP, TargetPort: intstr.FromString("http")}},
	}}
	moved := deployment("shop", "backend", map[string]string{"app": "backend"})
	moved.Template.Spec.Containers[0].Ports = []corev1.ContainerPort{http(9090)}
	q := engine.Query{
		Source:      podTarget("web", "frontend"),
		Destination: engine.Target{Kind: engine.KindService, Namespace: "shop", Name: "backend"},
		Port:        tcp(80),
	}

	s.Run("rollout", func() {
		snap := overlaySnapshot(only8080)
		snap.Pods[1].Spec.Containers[0].Ports = []corev1.ContainerPort{http(8080)}
		snap.Services = []corev1.Service{service}
		cmp := s.compareQuery(snap, engine.Overlay{Workloads: []engine.Workload{moved}}, q)

		s.Equal(engine.ResultReachable, cmp.Before.Result)
		s.Equal(engine.ResultNotReachable, cmp.After.Result)
		s.Require().Len(cmp.After.Groups, 2)
		s.Equal(engine.OriginAfterRollout, cmp.After.Groups[1].Origin)
		s.Equal(engine.Port{Number: 9090, Protocol: corev1.ProtocolTCP}, *cmp.After.PodPort)
	})
	s.Run("new workload", func() {
		snap := overlaySnapshot(only8080)
		snap.Pods = snap.Pods[:1]
		snap.Workloads = nil
		snap.Services = []corev1.Service{service}
		cmp := s.compareQuery(snap, engine.Overlay{Workloads: []engine.Workload{moved}}, q)

		s.Equal(engine.ResultUndetermined, cmp.Before.Result)
		s.Equal(engine.ResultNotReachable, cmp.After.Result)
		s.Equal(engine.OriginNotDeployed, cmp.After.Groups[1].Origin)
	})
}

// compareQuery evaluates q before and after o.
func (s *OverlaySuite) compareQuery(snap engine.Snapshot, o engine.Overlay, q engine.Query) engine.Comparison {
	before, err := engine.Evaluate(snap, q)
	s.Require().NoError(err)
	modified, err := engine.ApplyOverlay(snap, o)
	s.Require().NoError(err)
	after, err := engine.Evaluate(modified, q)
	s.Require().NoError(err)

	return engine.Compare(before, after)
}

// Whether an overlay workload existed is judged on the cluster: a running pod counts, and a
// workload an earlier overlay added does not.
func (s *OverlaySuite) TestWhatExisted() {
	pod := engine.Workload{Kind: engine.KindPod, Namespace: "shop", Name: "backend"}
	pod.Template.Labels = map[string]string{"app": "backend"}
	api := deployment("shop", "api", map[string]string{"app": "api"})
	apiTarget := engine.Target{Kind: engine.KindDeployment, Namespace: "shop", Name: "api"}

	s.Run("running pod", func() {
		modified, err := engine.ApplyOverlay(overlaySnapshot(), engine.Overlay{Workloads: []engine.Workload{pod}})
		s.Require().NoError(err)
		verdict, err := engine.Evaluate(modified, engine.Query{
			Source: podTarget("web", "frontend"), Destination: podTarget("shop", "backend"), Port: tcp(8080),
		})
		s.Require().NoError(err)
		s.Equal(engine.OriginAfterRollout, verdict.Groups[1].Origin)
	})
	s.Run("chained overlays", func() {
		first, err := engine.ApplyOverlay(overlaySnapshot(), engine.Overlay{Workloads: []engine.Workload{api}})
		s.Require().NoError(err)
		second, err := engine.ApplyOverlay(first, engine.Overlay{Workloads: []engine.Workload{api}})
		s.Require().NoError(err)
		verdict, err := engine.Evaluate(second, engine.Query{
			Source: podTarget("web", "frontend"), Destination: apiTarget, Port: tcp(8080),
		})
		s.Require().NoError(err)
		s.Equal(engine.OriginNotDeployed, verdict.Groups[1].Origin)
	})
}

// Only the origins ApplyOverlay sets are accepted from a library caller.
func (s *OverlaySuite) TestInvalidWorkloadOrigin() {
	for _, origin := range []engine.Origin{engine.OriginRunning, engine.OriginExternal, "Other"} {
		snap := overlaySnapshot()
		snap.Workloads[0].Origin = origin

		_, err := engine.Evaluate(snap, engine.Query{
			Source: podTarget("web", "frontend"), Destination: backendDeployment(), Port: tcp(8080),
		})

		s.Require().ErrorIs(err, engine.ErrInvalidQuery, origin)
	}
}

// Removed policies: a repeat is harmless, a policy in a namespace whose policies could not be
// read cannot be checked and is not an error, and a reference that is not namespace/name is.
func (s *OverlaySuite) TestRemovedEdgeCases() {
	deny := withIngress(netpol("shop", "deny", nil))

	_, err := engine.ApplyOverlay(overlaySnapshot(deny), engine.Overlay{Removed: []string{"shop/deny", "shop/deny"}})
	s.Require().NoError(err)

	forbidden := overlaySnapshot()
	forbidden.Gaps = []engine.Gap{{Namespace: "shop", Kind: "NetworkPolicy"}}
	_, err = engine.ApplyOverlay(forbidden, engine.Overlay{Removed: []string{"shop/deny"}})
	s.Require().NoError(err)

	_, err = engine.ApplyOverlay(overlaySnapshot(deny), engine.Overlay{Removed: []string{"deny"}})
	s.Require().ErrorIs(err, engine.ErrInvalidQuery)
}

// Identity is kind, namespace and name: a Deployment does not replace a StatefulSet of the same
// name, and an overlay Service replaces the cluster's.
func (s *OverlaySuite) TestIdentityIncludesTheKind() {
	snap := overlaySnapshot()
	snap.Services = []corev1.Service{{Namespace: "shop", Name: "backend"}}
	sts := deployment("shop", "backend", map[string]string{"app": "other"})
	sts.Kind = engine.KindStatefulSet
	svc := corev1.Service{Namespace: "shop", Name: "backend", Spec: corev1.ServiceSpec{
		Selector: map[string]string{"app": "backend"},
	}}

	modified, err := engine.ApplyOverlay(
		snap,
		engine.Overlay{Workloads: []engine.Workload{sts}, Services: []corev1.Service{svc}},
	)
	s.Require().NoError(err)

	s.Len(modified.Workloads, 2)
	s.Equal([]corev1.Service{svc}, modified.Services)
}

// The query port reaches the template pod of an overlay workload, and the after verdict depends
// on it.
func (s *OverlaySuite) TestOverlayWorkloadUsesTheQueryPort() {
	only8080 := withIngress(netpol("shop", "only-8080", map[string]string{"app": "backend"}),
		networkingv1.NetworkPolicyIngressRule{Ports: []networkingv1.NetworkPolicyPort{intPort(8080)}})
	rollout := engine.Overlay{
		Workloads: []engine.Workload{deployment("shop", "backend", map[string]string{"app": "backend"})},
	}

	for port, want := range map[int32]engine.Result{8080: engine.ResultReachable, 9090: engine.ResultNotReachable} {
		cmp := s.compareQuery(overlaySnapshot(only8080), rollout,
			engine.Query{Source: podTarget("web", "frontend"), Destination: backendDeployment(), Port: tcp(port)})
		s.Equal(want, cmp.After.Result, port)
	}
}

// A pair whose result stays the same but whose allowed ports change is listed in Changed.
func (s *OverlaySuite) TestChangedOnPortsOnly() {
	allow := func(ports ...int32) networkingv1.NetworkPolicy {
		rule := networkingv1.NetworkPolicyIngressRule{}
		for _, p := range ports {
			rule.Ports = append(rule.Ports, intPort(p))
		}

		return withIngress(netpol("shop", "allow", nil), rule)
	}
	cmp := s.compareQuery(
		overlaySnapshot(allow(8080)),
		engine.Overlay{Policies: []networkingv1.NetworkPolicy{allow(8080, 9090)}},
		engine.Query{Source: podTarget("web", "frontend"), Destination: podTarget("shop", "backend")},
	)

	s.Equal(engine.ResultReachable, cmp.Before.Result)
	s.Equal(engine.ResultReachable, cmp.After.Result)
	s.Len(cmp.Changed, 1)
}

// Identity includes the namespace: an overlay policy or a removal in shop leaves a policy with the
// same name in web alone.
func (s *OverlaySuite) TestIdentityIncludesTheNamespace() {
	webDeny := withEgress(netpol("web", "deny", nil))
	shopAllow := withIngress(netpol("shop", "deny", nil), networkingv1.NetworkPolicyIngressRule{})

	for name, o := range map[string]engine.Overlay{
		"replace": {Policies: []networkingv1.NetworkPolicy{shopAllow}},
		"remove":  {Removed: []string{"shop/deny"}},
	} {
		cmp := s.compare(
			overlaySnapshot(webDeny, shopAllow),
			o,
			podTarget("web", "frontend"),
			podTarget("shop", "backend"),
		)
		s.Equal(engine.ResultNotReachable, cmp.After.Result, name)
	}
}

// Workload identity and existence: a StatefulSet named like a Deployment is new, the same new
// workload twice in one overlay is still new, and a workload without namespace takes the context
// namespace.
func (s *OverlaySuite) TestWorkloadIdentity() {
	sts := deployment("shop", "backend", map[string]string{"app": "backend"})
	sts.Kind = engine.KindStatefulSet
	api := deployment("", "api", map[string]string{"app": "api"})
	apiV2 := deployment("shop", "api", map[string]string{"app": "api", "v": "2"})

	modified, err := engine.ApplyOverlay(
		overlaySnapshot(),
		engine.Overlay{Workloads: []engine.Workload{sts, api, apiV2}},
	)
	s.Require().NoError(err)

	origins := map[string]engine.Origin{}
	for _, w := range modified.Workloads {
		origins[string(w.Kind)+" "+w.Namespace+"/"+w.Name] = w.Origin
	}
	s.Equal(map[string]engine.Origin{
		"Deployment shop/backend":  "",
		"StatefulSet shop/backend": engine.OriginNotDeployed,
		"Deployment shop/api":      engine.OriginNotDeployed,
	}, origins)
}

// Removing a policy takes its unsupported fields with it, and overlay unsupported entries without
// namespace take the context namespace.
func (s *OverlaySuite) TestUnsupportedBookkeeping() {
	future := withIngress(netpol("shop", "future", nil), networkingv1.NetworkPolicyIngressRule{})
	snap := overlaySnapshot(future)
	snap.Unsupported = []engine.UnsupportedPolicy{{Namespace: "shop", Name: "future", Field: "spec.x"}}

	removed := s.compare(
		snap,
		engine.Overlay{Removed: []string{"shop/future"}},
		podTarget("web", "frontend"),
		podTarget("shop", "backend"),
	)
	s.Equal(engine.ResultReachable, removed.After.Result)

	brought := s.compare(overlaySnapshot(), engine.Overlay{
		Policies:    []networkingv1.NetworkPolicy{future},
		Unsupported: []engine.UnsupportedPolicy{{Name: "future", Field: "spec.x"}},
	}, podTarget("web", "frontend"), podTarget("shop", "backend"))
	s.Equal(engine.ResultUndetermined, brought.After.Result)
}

// A namespace that does not exist yet: its labels come from the
// overlay, and a workload in it can be the source.
func (s *OverlaySuite) TestNewNamespace() {
	fromBatch := withIngress(netpol("shop", "from-batch", nil), fromPeers(nsPeer(map[string]string{"team": "batch"})))
	modified, err := engine.ApplyOverlay(overlaySnapshot(fromBatch), engine.Overlay{
		Namespaces: []corev1.Namespace{namespace("batch", map[string]string{"team": "batch"})},
		Workloads:  []engine.Workload{deployment("batch", "job", map[string]string{"app": "job"})},
	})
	s.Require().NoError(err)

	verdict, err := engine.Evaluate(modified, engine.Query{
		Source:      engine.Target{Kind: engine.KindDeployment, Namespace: "batch", Name: "job"},
		Destination: podTarget("shop", "backend"),
		Port:        tcp(8080),
	})
	s.Require().NoError(err)

	s.Equal(engine.ResultReachable, verdict.Result)
}

// An overlay workload whose cluster object could not be read may already run with other pods, so
// a verdict built on its template as if it were new would be a guess.
func (s *OverlaySuite) TestOverlayWorkloadWhoseReadWasForbidden() {
	snap := overlaySnapshot(withIngress(netpol("shop", "deny", map[string]string{"app": "backend"})))
	snap.Workloads = nil
	snap.Gaps = []engine.Gap{{Namespace: "shop", Kind: "Deployment", Name: "backend"}}
	modified, err := engine.ApplyOverlay(snap, engine.Overlay{
		Workloads: []engine.Workload{deployment("shop", "backend", map[string]string{"app": "backend2"})},
	})
	s.Require().NoError(err)

	verdict, err := engine.Evaluate(modified, engine.Query{
		Source: podTarget("web", "frontend"), Destination: backendDeployment(), Port: tcp(8080),
	})
	s.Require().NoError(err)

	s.Equal(engine.ResultUndetermined, verdict.Result)
	s.Contains(verdict.Summary, "Deployment shop/backend could not be read")
}
