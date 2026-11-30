package kube_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"strings"

	"github.com/stretchr/testify/suite"

	"github.com/CDimonaco/varco/internal/kube"
	"github.com/CDimonaco/varco/pkg/engine"
)

type ManifestSuite struct {
	suite.Suite
}

func TestManifestSuite(t *testing.T) {
	t.Parallel()
	suite.Run(t, new(ManifestSuite))
}

// write puts files in a fresh directory and returns it.
func (s *ManifestSuite) write(files map[string]string) string {
	dir := s.T().TempDir()
	for name, content := range files {
		path := filepath.Join(dir, name)
		s.Require().NoError(os.MkdirAll(filepath.Dir(path), 0o700))
		s.Require().NoError(os.WriteFile(path, []byte(content), 0o600))
	}

	return dir
}

const allKinds = `
apiVersion: v1
kind: Namespace
metadata: {name: batch, labels: {team: batch}}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: deny, namespace: shop}
spec: {podSelector: {}, policyTypes: [Ingress]}
---
apiVersion: v1
kind: Service
metadata: {name: backend}
spec: {selector: {app: backend}, ports: [{port: 80, targetPort: http}]}
---
# an empty document is skipped
---
null
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: api, namespace: shop}
spec:
  selector: {matchLabels: {app: api}}
  template:
    metadata: {labels: {app: api}}
    spec: {containers: [{name: api, ports: [{name: http, containerPort: 8080}]}]}
---
apiVersion: v1
kind: Pod
metadata: {name: debug, labels: {app: debug}}
spec: {containers: [{name: debug}]}
`

// Research R5: multi-document YAML, every kind varco reads, objects without namespace in the
// context namespace.
func (s *ManifestSuite) TestEveryKindFromYAML() {
	dir := s.write(map[string]string{"all.yaml": allKinds})

	o, err := kube.ReadManifests([]string{filepath.Join(dir, "all.yaml")}, "shop")
	s.Require().NoError(err)

	s.Require().Len(o.Namespaces, 1)
	s.Equal(map[string]string{"team": "batch"}, o.Namespaces[0].Labels)
	s.Require().Len(o.Policies, 1)
	s.Equal("shop/deny", o.Policies[0].Namespace+"/"+o.Policies[0].Name)
	s.Require().Len(o.Services, 1)
	s.Equal("shop", o.Services[0].Namespace)
	s.Require().Len(o.Workloads, 2)
	s.Equal(engine.KindDeployment, o.Workloads[0].Kind)
	s.Equal(map[string]string{"app": "api"}, o.Workloads[0].Selector.MatchLabels)
	s.Equal(int32(8080), o.Workloads[0].Template.Spec.Containers[0].Ports[0].ContainerPort)
	s.Equal(engine.Workload{Kind: engine.KindPod, Namespace: "shop", Name: "debug"},
		engine.Workload{Kind: o.Workloads[1].Kind, Namespace: o.Workloads[1].Namespace, Name: o.Workloads[1].Name})
	s.Equal(map[string]string{"app": "debug"}, o.Workloads[1].Template.Labels)
}

// JSON documents, one after the other or as a List, decode like YAML.
func (s *ManifestSuite) TestJSONAndLists() {
	policy := `{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": {"name": "%s", "namespace": "shop"}, "spec": {"podSelector": {}}}`
	dir := s.write(map[string]string{
		"two.json": fmt.Sprintf(policy, "a") + "\n" + fmt.Sprintf(policy, "b"),
		"list.yaml": `apiVersion: v1
kind: List
items:
- {apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: c, namespace: shop}, spec: {podSelector: {}}}
- apiVersion: networking.k8s.io/v1
  kind: NetworkPolicyList
  items:
  - {apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: d, namespace: shop}, spec: {podSelector: {}}}
`,
	})

	o, err := kube.ReadManifests([]string{filepath.Join(dir, "two.json"), filepath.Join(dir, "list.yaml")}, "shop")
	s.Require().NoError(err)

	var names []string
	for _, p := range o.Policies {
		names = append(names, p.Name)
	}
	s.Equal([]string{"a", "b", "c", "d"}, names)
}

// docs/cli.md: a directory is read like kubectl apply -f, not recursively, only files ending
// in .yaml, .yml or .json, in name order.
func (s *ManifestSuite) TestDirectory() {
	policy := "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: %s, namespace: shop}\nspec: {podSelector: {}}\n"
	dir := s.write(map[string]string{
		"b.yml":           fmt.Sprintf(policy, "b"),
		"a.yaml":          fmt.Sprintf(policy, "a"),
		"c.json":          `{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "c", "namespace": "shop"}, "spec": {"podSelector": {}}}`,
		"notes.txt":       "not a manifest",
		"nested/d.yaml":   fmt.Sprintf(policy, "d"),
		"sub.yaml/e.yaml": fmt.Sprintf(policy, "e"),
	})

	o, err := kube.ReadManifests([]string{dir}, "shop")
	s.Require().NoError(err)

	var names []string
	for _, p := range o.Policies {
		names = append(names, p.Name)
	}
	s.Equal([]string{"a", "b", "c"}, names)
}

// Unknown fields of a NetworkPolicy make it unsupported, as for a policy read from the cluster.
// Among duplicates only the one that wins, the last, counts.
func (s *ManifestSuite) TestUnsupportedPolicies() {
	future := "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: p}\nspec: {podSelector: {}, ingress: [{newPeer: {}}]}\n"
	plain := "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: p, namespace: shop}\nspec: {podSelector: {}}\n"

	for name, tc := range map[string]struct {
		content string
		want    []engine.UnsupportedPolicy
	}{
		"unknown field":      {future, []engine.UnsupportedPolicy{{Namespace: "shop", Name: "p", Field: "spec.ingress[0].newPeer"}}},
		"later clean wins":   {future + "---\n" + plain, nil},
		"later unknown wins": {plain + "---\n" + future, []engine.UnsupportedPolicy{{Namespace: "shop", Name: "p", Field: "spec.ingress[0].newPeer"}}},
		"same name, other namespace": {future + "---\n" + strings.Replace(plain, "shop", "other", 1),
			[]engine.UnsupportedPolicy{{Namespace: "shop", Name: "p", Field: "spec.ingress[0].newPeer"}}},
		"other name, same namespace": {future + "---\n" + strings.Replace(plain, "name: p", "name: q", 1),
			[]engine.UnsupportedPolicy{{Namespace: "shop", Name: "p", Field: "spec.ingress[0].newPeer"}}},
	} {
		s.Run(name, func() {
			dir := s.write(map[string]string{"p.yaml": tc.content})

			o, err := kube.ReadManifests([]string{filepath.Join(dir, "p.yaml")}, "shop")
			s.Require().NoError(err)

			s.Equal(tc.want, o.Unsupported)
		})
	}
}

// Research R5: anything varco does not evaluate is an input error that names the file, as are a
// missing file and a document that is not YAML or JSON.
func (s *ManifestSuite) TestInputErrors() {
	dir := s.write(map[string]string{
		"configmap.yaml":      "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: settings}\n",
		"old-policy.yaml":     "apiVersion: extensions/v1beta1\nkind: NetworkPolicy\nmetadata: {name: p}\n",
		"broken.yaml":         "apiVersion: v1\nkind: [Namespace\n",
		"no-kind.yaml":        "metadata: {name: x}\n",
		"list-configmap.yaml": "apiVersion: v1\nkind: List\nitems:\n- {apiVersion: v1, kind: ConfigMap, metadata: {name: c}}\n",
		"bad-policy.yaml":     "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: p}\nspec: {podSelector: x}\n",
		"no-name.yaml":        "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {generateName: p-}\nspec: {podSelector: {}}\n",
		"typo.yaml":           "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d}\nspec: {selector: {matchLabels: {app: d}}, template: {metadata: {lables: {app: d}}}}\n",
		"wrong-case.yaml":     "apiVersion: v1\nkind: Service\nmetadata: {name: s}\nspec: {Selector: {app: s}}\n",
		"duplicate-key.json":  `{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "p"}, "spec": {"podSelector": {}, "podSelector": {}}}`,
		"comments-only.yaml":  "# nothing here\n",
	})

	for _, name := range []string{
		"configmap.yaml", "old-policy.yaml", "broken.yaml", "no-kind.yaml", "missing.yaml",
		"list-configmap.yaml", "bad-policy.yaml", "no-name.yaml", "typo.yaml", "wrong-case.yaml",
		"duplicate-key.json", "comments-only.yaml",
	} {
		s.Run(name, func() {
			_, err := kube.ReadManifests([]string{filepath.Join(dir, name)}, "shop")

			s.Require().ErrorIs(err, kube.ErrManifest)
			s.ErrorContains(err, name)
		})
	}
}

// T043: every workload kind varco resolves is decoded with its own kind, selector and template,
// and takes the context namespace when it has none.
func (s *ManifestSuite) TestWorkloadKinds() {
	for apiKind, want := range map[string]engine.TargetKind{
		"apps/v1 Deployment":  engine.KindDeployment,
		"apps/v1 StatefulSet": engine.KindStatefulSet,
		"apps/v1 DaemonSet":   engine.KindDaemonSet,
		"apps/v1 ReplicaSet":  engine.KindReplicaSet,
		"batch/v1 Job":        engine.KindJob,
	} {
		s.Run(apiKind, func() {
			apiVersion, kind, _ := strings.Cut(apiKind, " ")
			dir := s.write(map[string]string{"w.yaml": fmt.Sprintf(`apiVersion: %s
kind: %s
metadata: {name: w}
spec:
  selector: {matchLabels: {app: w}}
  template: {metadata: {labels: {app: w}}, spec: {containers: [{name: w}]}}
`, apiVersion, kind)})

			o, err := kube.ReadManifests([]string{filepath.Join(dir, "w.yaml")}, "shop")
			s.Require().NoError(err)
			s.Require().Len(o.Workloads, 1)

			w := o.Workloads[0]
			s.Equal(want, w.Kind)
			s.Equal("shop/w", w.Namespace+"/"+w.Name)
			s.Equal(map[string]string{"app": "w"}, w.Selector.MatchLabels)
			s.Equal(map[string]string{"app": "w"}, w.Template.Labels)
		})
	}
}

// An empty directory gives no object at all, which is an input error, as with kubectl apply: an
// empty overlay would make "nothing changes" look like an answer.
func (s *ManifestSuite) TestNoObjects() {
	_, err := kube.ReadManifests([]string{s.T().TempDir()}, "shop")

	s.Require().ErrorIs(err, kube.ErrManifest)
	s.ErrorContains(err, "no objects")
}
