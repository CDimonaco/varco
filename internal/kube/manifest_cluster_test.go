package kube_test

import (
	"path/filepath"

	"github.com/CDimonaco/varco/internal/kube"
	"github.com/CDimonaco/varco/pkg/engine"
)

// clusterPolicy is a ClusterNetworkPolicy manifest of apiVersion, with extra appended to its
// spec.
func clusterPolicy(apiVersion, name, extra string) string {
	return `apiVersion: policy.networking.k8s.io/` + apiVersion + `
kind: ClusterNetworkPolicy
metadata: {name: ` + name + `}
spec:
  tier: Admin
  priority: 10
  subject: {namespaces: {}}
  ingress: [{action: Deny, from: [{namespaces: {}}]}]
` + extra
}

// Manifests: a ClusterNetworkPolicy in either served version, decoded as the cluster's are: an
// unknown field in the spec keeps the policy but marks it unsupported, without namespace since
// the policy is cluster-scoped.
func (s *ManifestSuite) TestClusterNetworkPolicies() {
	s.Run("both versions", func() {
		dir := s.write(map[string]string{"cnp.yaml": clusterPolicy("v1beta1", "new", "") + "---\n" +
			clusterPolicy("v1alpha2", "old", "")})

		o, err := kube.ReadManifests([]string{filepath.Join(dir, "cnp.yaml")}, "shop")

		s.Require().NoError(err)
		s.Require().Len(o.ClusterPolicies, 2)
		s.Equal("new", o.ClusterPolicies[0].Name)
		s.Equal("old", o.ClusterPolicies[1].Name)
		s.Len(o.ClusterPolicies[1].Spec.Ingress, 1)
		s.Empty(o.Unsupported)
	})
	s.Run("a namespace in the manifest is ignored", func() {
		dir := s.write(map[string]string{"cnp.yaml": `apiVersion: policy.networking.k8s.io/v1beta1
kind: ClusterNetworkPolicy
metadata: {name: guard, namespace: shop}
spec: {tier: Admin, priority: 10, subject: {namespaces: {}}}
`})

		o, err := kube.ReadManifests([]string{filepath.Join(dir, "cnp.yaml")}, "shop")

		s.Require().NoError(err)
		s.Require().Len(o.ClusterPolicies, 1)
		s.Empty(o.ClusterPolicies[0].Namespace)
	})
	s.Run("an unknown field in the spec is unsupported", func() {
		dir := s.write(map[string]string{"cnp.yaml": clusterPolicy("v1beta1", "future", "  satellites: {}\n")})

		o, err := kube.ReadManifests([]string{filepath.Join(dir, "cnp.yaml")}, "shop")

		s.Require().NoError(err)
		s.Len(o.ClusterPolicies, 1)
		s.Equal([]engine.UnsupportedPolicy{{Name: "future", Field: "spec.satellites"}}, o.Unsupported)
	})
	s.Run("only the last of a duplicate is described", func() {
		dir := s.write(map[string]string{"cnp.yaml": clusterPolicy("v1beta1", "guard", "  satellites: {}\n") +
			"---\n" + clusterPolicy("v1beta1", "guard", "")})

		o, err := kube.ReadManifests([]string{filepath.Join(dir, "cnp.yaml")}, "shop")

		s.Require().NoError(err)
		s.Len(o.ClusterPolicies, 2)
		s.Empty(o.Unsupported)
	})
	s.Run("v1alpha2 with an unknown field in the spec", func() {
		dir := s.write(map[string]string{"cnp.yaml": clusterPolicy("v1alpha2", "future", "  satellites: {}\n")})

		o, err := kube.ReadManifests([]string{filepath.Join(dir, "cnp.yaml")}, "shop")

		s.Require().NoError(err)
		s.Equal([]engine.UnsupportedPolicy{{Name: "future", Field: "spec.satellites"}}, o.Unsupported)
	})
	s.Run("only the replaced one loses its entry", func() {
		dir := s.write(map[string]string{"cnp.yaml": clusterPolicy("v1beta1", "a", "  satellites: {}\n") +
			"---\n" + clusterPolicy("v1beta1", "b", "")})

		o, err := kube.ReadManifests([]string{filepath.Join(dir, "cnp.yaml")}, "shop")

		s.Require().NoError(err)
		s.Equal([]engine.UnsupportedPolicy{{Name: "a", Field: "spec.satellites"}}, o.Unsupported)
	})
	for name, manifest := range map[string]string{
		"a v1alpha2 policy without name": `apiVersion: policy.networking.k8s.io/v1alpha2
kind: ClusterNetworkPolicy
metadata: {}
spec: {tier: Admin, priority: 10, subject: {namespaces: {}}}
`,
		"misspelled labels": `apiVersion: policy.networking.k8s.io/v1beta1
kind: ClusterNetworkPolicy
metadata: {name: guard, labls: {a: b}}
spec: {tier: Admin, priority: 10, subject: {namespaces: {}}}
`,
		"a top-level key like spec": clusterPolicy("v1beta1", "guard", "specs: {}\n"),
		// A typo after an unknown spec field must not hide behind it.
		"a typo next to an unknown spec field": clusterPolicy("v1beta1", "guard", "  satellites: {}\nstauts: {}\n"),
		"a key given twice after an unknown spec field": `{"apiVersion": "policy.networking.k8s.io/v1beta1", ` +
			`"kind": "ClusterNetworkPolicy", "metadata": {"name": "guard"}, "spec": {"satellites": {}, ` +
			`"tier": "Admin", "tier": "Baseline", "priority": 10, "subject": {"namespaces": {}}}}`,
		"misspelled metadata": `apiVersion: policy.networking.k8s.io/v1beta1
kind: ClusterNetworkPolicy
metdata: {name: guard}
spec: {tier: Admin, priority: 10, subject: {namespaces: {}}}
`,
		"no name": `apiVersion: policy.networking.k8s.io/v1beta1
kind: ClusterNetworkPolicy
metadata: {}
spec: {tier: Admin, priority: 10, subject: {namespaces: {}}}
`,
		// JSON: in YAML the decoder keeps the last of a key given twice before any check sees it.
		"a key given twice": `{"apiVersion": "policy.networking.k8s.io/v1beta1", "kind": "ClusterNetworkPolicy", ` +
			`"metadata": {"name": "guard"}, "spec": {"tier": "Admin", "tier": "Baseline", "priority": 10, ` +
			`"subject": {"namespaces": {}}}}`,
		"an unknown version": clusterPolicy("v1", "guard", ""),
		"the earlier API":    "apiVersion: policy.networking.k8s.io/v1alpha1\nkind: AdminNetworkPolicy\nmetadata: {name: x}\n",
	} {
		s.Run("input error: "+name, func() {
			dir := s.write(map[string]string{"cnp.yaml": manifest})

			_, err := kube.ReadManifests([]string{filepath.Join(dir, "cnp.yaml")}, "shop")

			s.Require().ErrorIs(err, kube.ErrManifest)
		})
	}
}
