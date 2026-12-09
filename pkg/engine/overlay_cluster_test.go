package engine_test

import (
	networkingv1 "k8s.io/api/networking/v1"
	npav1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"github.com/CDimonaco/varco/pkg/engine"
)

// TestClusterPolicies checks the what-if of ClusterNetworkPolicies: an overlay policy replaces
// the cluster policy of the same name or is added, the later duplicate wins, and a removed one is
// left out. ClusterNetworkPolicies are cluster-scoped, so the name alone identifies them.
func (s *OverlaySuite) TestClusterPolicies() {
	denyGuard := ingressOf(cnp("guard", npav1beta1.AdminTier, 10, "shop"), fromWeb("", deny))
	acceptGuard := ingressOf(cnp("guard", npav1beta1.AdminTier, 10, "shop"), fromWeb("", accept))
	other := ingressOf(cnp("other", npav1beta1.AdminTier, 20, "shop"), fromWeb("", deny))

	for name, tc := range map[string]struct {
		cluster []npav1beta1.ClusterNetworkPolicy
		overlay engine.Overlay
		before  engine.Result
		after   engine.Result
	}{
		"replaced by name": {
			[]npav1beta1.ClusterNetworkPolicy{denyGuard},
			engine.Overlay{ClusterPolicies: []npav1beta1.ClusterNetworkPolicy{acceptGuard}},
			engine.ResultNotReachable, engine.ResultReachable,
		},
		"added": {
			nil,
			engine.Overlay{ClusterPolicies: []npav1beta1.ClusterNetworkPolicy{denyGuard}},
			engine.ResultReachable, engine.ResultNotReachable,
		},
		"the later duplicate wins": {
			nil,
			engine.Overlay{ClusterPolicies: []npav1beta1.ClusterNetworkPolicy{denyGuard, acceptGuard}},
			engine.ResultReachable, engine.ResultReachable,
		},
		"removed": {
			[]npav1beta1.ClusterNetworkPolicy{denyGuard},
			engine.Overlay{RemovedCluster: []string{"guard"}},
			engine.ResultNotReachable, engine.ResultReachable,
		},
		"an overlay policy removed": {
			nil,
			engine.Overlay{ClusterPolicies: []npav1beta1.ClusterNetworkPolicy{denyGuard}, RemovedCluster: []string{"guard"}},
			engine.ResultReachable, engine.ResultReachable,
		},
		"another policy kept": {
			[]npav1beta1.ClusterNetworkPolicy{denyGuard, other},
			engine.Overlay{RemovedCluster: []string{"guard"}},
			engine.ResultNotReachable, engine.ResultNotReachable,
		},
	} {
		s.Run(name, func() {
			snap := overlaySnapshot()
			snap.ClusterPolicies = tc.cluster

			got := s.compare(snap, tc.overlay, podTarget("web", "frontend"), backendDeployment())

			s.Equal(tc.before, got.Before.Result)
			s.Equal(tc.after, got.After.Result)
		})
	}
}

func (s *OverlaySuite) TestRemovingAnUnknownClusterPolicy() {
	s.Run("is an error", func() {
		_, err := engine.ApplyOverlay(overlaySnapshot(), engine.Overlay{RemovedCluster: []string{"nope"}})

		s.Require().ErrorIs(err, engine.ErrPolicyNotFound)
	})
	s.Run("is not an error when the list could not be read", func() {
		snap := overlaySnapshot()
		snap.Gaps = []engine.Gap{{Kind: "ClusterNetworkPolicy"}}

		_, err := engine.ApplyOverlay(snap, engine.Overlay{RemovedCluster: []string{"nope"}})

		s.Require().NoError(err)
	})
	s.Run("a namespaced name is not a ClusterNetworkPolicy name", func() {
		_, err := engine.ApplyOverlay(overlaySnapshot(), engine.Overlay{RemovedCluster: []string{"shop/guard"}})

		s.Require().ErrorIs(err, engine.ErrInvalidQuery)
	})
	s.Run("a NetworkPolicy of that name does not count", func() {
		snap := overlaySnapshot(withIngress(netpol("shop", "guard", nil)))

		_, err := engine.ApplyOverlay(snap, engine.Overlay{RemovedCluster: []string{"guard"}})

		s.Require().ErrorIs(err, engine.ErrPolicyNotFound)
	})
}

// TestClusterUnsupportedFollowsThePolicy checks that an unknown field travels with its
// ClusterNetworkPolicy and keeps the empty namespace that marks it as cluster-scoped.
func (s *OverlaySuite) TestClusterUnsupportedFollowsThePolicy() {
	denyGuard := ingressOf(cnp("guard", npav1beta1.AdminTier, 10, "shop"), fromWeb("", deny))
	unsupported := engine.UnsupportedPolicy{Name: "guard", Field: "spec.ingress[0].newField"}

	s.Run("an overlay policy brings its own", func() {
		modified, err := engine.ApplyOverlay(overlaySnapshot(), engine.Overlay{
			ClusterPolicies: []npav1beta1.ClusterNetworkPolicy{denyGuard},
			Unsupported:     []engine.UnsupportedPolicy{unsupported},
		})

		s.Require().NoError(err)
		s.Equal([]engine.UnsupportedPolicy{unsupported}, modified.Unsupported)
	})
	s.Run("a replaced policy takes its own away", func() {
		snap := overlaySnapshot()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{denyGuard}
		snap.Unsupported = []engine.UnsupportedPolicy{unsupported}

		modified, err := engine.ApplyOverlay(
			snap,
			engine.Overlay{ClusterPolicies: []npav1beta1.ClusterNetworkPolicy{denyGuard}},
		)

		s.Require().NoError(err)
		s.Empty(modified.Unsupported)
	})
	s.Run("a removed policy takes its own away", func() {
		snap := overlaySnapshot()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{denyGuard}
		snap.Unsupported = []engine.UnsupportedPolicy{unsupported}

		modified, err := engine.ApplyOverlay(snap, engine.Overlay{RemovedCluster: []string{"guard"}})

		s.Require().NoError(err)
		s.Empty(modified.Unsupported)
		s.Empty(modified.ClusterPolicies)
	})
	s.Run("a name both kinds use marks both", func() {
		modified, err := engine.ApplyOverlay(overlaySnapshot(), engine.Overlay{
			Policies:        []networkingv1.NetworkPolicy{withIngress(netpol("", "guard", nil))},
			ClusterPolicies: []npav1beta1.ClusterNetworkPolicy{denyGuard},
			Unsupported:     []engine.UnsupportedPolicy{unsupported},
		})

		s.Require().NoError(err)
		s.ElementsMatch([]engine.UnsupportedPolicy{
			unsupported, {Namespace: "shop", Name: "guard", Field: unsupported.Field},
		}, modified.Unsupported)
	})
	s.Run("an entry without namespace is not a namespaced NetworkPolicy's", func() {
		// A NetworkPolicy's entry carries its namespace, as the manifest decoder writes it.
		modified, err := engine.ApplyOverlay(overlaySnapshot(), engine.Overlay{
			Policies:        []networkingv1.NetworkPolicy{withIngress(netpol("shop", "guard", nil))},
			ClusterPolicies: []npav1beta1.ClusterNetworkPolicy{denyGuard},
			Unsupported:     []engine.UnsupportedPolicy{unsupported},
		})

		s.Require().NoError(err)
		s.Equal([]engine.UnsupportedPolicy{unsupported}, modified.Unsupported)
	})
	s.Run("a NetworkPolicy's entry still takes the context namespace", func() {
		modified, err := engine.ApplyOverlay(overlaySnapshot(), engine.Overlay{
			Policies:    []networkingv1.NetworkPolicy{withIngress(netpol("", "allow", nil))},
			Unsupported: []engine.UnsupportedPolicy{{Name: "allow", Field: "spec.newField"}},
		})

		s.Require().NoError(err)
		s.Equal([]engine.UnsupportedPolicy{{Namespace: "shop", Name: "allow", Field: "spec.newField"}},
			modified.Unsupported)
	})
}

func (s *OverlaySuite) TestClusterPoliciesOfTheSnapshotAreNotModified() {
	denyGuard := ingressOf(cnp("guard", npav1beta1.AdminTier, 10, "shop"), fromWeb("", deny))
	acceptGuard := ingressOf(cnp("guard", npav1beta1.AdminTier, 10, "shop"), fromWeb("", accept))
	snap := overlaySnapshot()
	snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{denyGuard}

	_, err := engine.ApplyOverlay(snap, engine.Overlay{
		ClusterPolicies: []npav1beta1.ClusterNetworkPolicy{acceptGuard}, RemovedCluster: []string{"guard"},
	})

	s.Require().NoError(err)
	s.Equal([]npav1beta1.ClusterNetworkPolicy{denyGuard}, snap.ClusterPolicies)
}

// TestOverlayWithoutContextNamespace refuses a policy without namespace when the context has none:
// it would land in the empty namespace that marks cluster-scoped entries, and replacing it could
// take away the entry of a ClusterNetworkPolicy of the same name.
func (s *OverlaySuite) TestOverlayWithoutContextNamespace() {
	snap := overlaySnapshot()
	snap.Context.Namespace = ""

	_, err := engine.ApplyOverlay(snap, engine.Overlay{
		Policies: []networkingv1.NetworkPolicy{withIngress(netpol("", "guard", nil))},
	})

	s.Require().ErrorIs(err, engine.ErrInvalidQuery)
}

// TestClusterOverlayEdges covers the Unsupported entries no other test pins and the names
// RemovedCluster refuses or tolerates.
func (s *OverlaySuite) TestClusterOverlayEdges() {
	guard := ingressOf(cnp("guard", npav1beta1.AdminTier, 10, "shop"), fromWeb("", deny))
	other := ingressOf(cnp("other", npav1beta1.AdminTier, 20, "shop"), fromWeb("", deny))

	s.Run("a namespaced entry is the NetworkPolicy's only", func() {
		entry := engine.UnsupportedPolicy{Namespace: "shop", Name: "guard", Field: "spec.newField"}
		modified, err := engine.ApplyOverlay(overlaySnapshot(), engine.Overlay{
			Policies:        []networkingv1.NetworkPolicy{withIngress(netpol("shop", "guard", nil))},
			ClusterPolicies: []npav1beta1.ClusterNetworkPolicy{guard},
			Unsupported:     []engine.UnsupportedPolicy{entry},
		})

		s.Require().NoError(err)
		s.Equal([]engine.UnsupportedPolicy{entry}, modified.Unsupported)
	})
	s.Run("an entry no ClusterNetworkPolicy is named after is a NetworkPolicy's", func() {
		modified, err := engine.ApplyOverlay(overlaySnapshot(), engine.Overlay{
			Policies:        []networkingv1.NetworkPolicy{withIngress(netpol("", "allow", nil))},
			ClusterPolicies: []npav1beta1.ClusterNetworkPolicy{other},
			Unsupported:     []engine.UnsupportedPolicy{{Name: "allow", Field: "spec.newField"}},
		})

		s.Require().NoError(err)
		s.Equal([]engine.UnsupportedPolicy{{Namespace: "shop", Name: "allow", Field: "spec.newField"}},
			modified.Unsupported)
	})
	s.Run("an empty name is invalid", func() {
		_, err := engine.ApplyOverlay(overlaySnapshot(), engine.Overlay{RemovedCluster: []string{""}})

		s.Require().ErrorIs(err, engine.ErrInvalidQuery)
	})
	s.Run("a name given twice is removed once", func() {
		snap := overlaySnapshot()
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{guard}

		modified, err := engine.ApplyOverlay(snap, engine.Overlay{RemovedCluster: []string{"guard", "guard"}})

		s.Require().NoError(err)
		s.Empty(modified.ClusterPolicies)
	})
	s.Run("a gap in one namespace does not hide an unknown name", func() {
		snap := overlaySnapshot()
		snap.Gaps = []engine.Gap{{Namespace: "shop", Kind: "ClusterNetworkPolicy"}}

		_, err := engine.ApplyOverlay(snap, engine.Overlay{RemovedCluster: []string{"nope"}})

		s.Require().ErrorIs(err, engine.ErrPolicyNotFound)
	})
}
