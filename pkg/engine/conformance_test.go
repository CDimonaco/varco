package engine_test

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"text/template"

	"github.com/stretchr/testify/suite"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/json"
	npav1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"github.com/CDimonaco/varco/pkg/engine"
)

// The upstream conformance suite of sigs.k8s.io/network-policy-api v0.3.1 (conformance/tests)
// runs against the manifests in testdata/conformance, copied from conformance/base. Each upstream
// PokeServer(client, server, protocol, port, expected) becomes one probe here.

// conformanceDir holds the copied manifests.
const conformanceDir = "testdata/conformance"

// probe is one upstream PokeServer call: can the client pod reach the server pod on port.
type probe struct {
	client, server string // "namespace/pod"
	port           engine.Port
	reachable      bool
}

// loadConformance decodes the base manifests and the given policy files into a snapshot. The
// StatefulSets have no pods in the files, so each replica becomes a running pod named as the
// StatefulSet controller names them, with an IP derived from the namespace and replica index.
func loadConformance(files ...string) (engine.Snapshot, error) {
	// Upstream renders the manifests as Go templates, filling in free host ports for the
	// host-network centaur StatefulSet; any distinct values do here.
	values := struct{ HostNetworkPorts []int32 }{
		HostNetworkPorts: []int32{34345, 34346, 34347, 34348, 34349, 34350, 34351, 34352},
	}
	var snap engine.Snapshot
	for _, file := range append([]string{"manifests.yaml"}, files...) {
		tmpl, err := template.ParseFiles(filepath.Join(conformanceDir, file))
		if err != nil {
			return snap, fmt.Errorf("parse %s: %w", file, err)
		}
		var rendered bytes.Buffer
		if err = tmpl.Execute(&rendered, values); err != nil {
			return snap, fmt.Errorf("render %s: %w", file, err)
		}
		reader := yaml.NewYAMLReader(bufio.NewReader(&rendered))
		for {
			var doc []byte
			doc, err = reader.Read()
			if errors.Is(err, io.EOF) {
				break
			}
			if err == nil {
				err = addObject(&snap, doc)
			}
			if err != nil {
				return snap, fmt.Errorf("%s: %w", file, err)
			}
		}
	}

	return snap, nil
}

// addObject decodes one YAML document strictly and adds it to snap.
func addObject(snap *engine.Snapshot, doc []byte) error {
	raw, err := yaml.ToJSON(doc)
	if err != nil {
		return fmt.Errorf("convert to JSON: %w", err)
	}
	var meta struct {
		Kind string `json:"kind"`
	}
	if err = json.UnmarshalCaseSensitivePreserveInts(raw, &meta); err != nil {
		return fmt.Errorf("read kind: %w", err)
	}
	var (
		ns     corev1.Namespace
		sts    appsv1.StatefulSet
		netpol networkingv1.NetworkPolicy
		cnp    npav1beta1.ClusterNetworkPolicy
		into   any
	)
	switch meta.Kind {
	case "":
		// A document holding only comments, before the first object.
		return nil
	case "Namespace":
		into = &ns
	case "StatefulSet":
		into = &sts
	case "NetworkPolicy":
		into = &netpol
	case "ClusterNetworkPolicy":
		into = &cnp
	default:
		return fmt.Errorf("unexpected kind %s", meta.Kind)
	}
	strictErrs, err := json.UnmarshalStrict(raw, into)
	if err == nil {
		err = errors.Join(strictErrs...)
	}
	if err != nil {
		return fmt.Errorf("decode %s: %w", meta.Kind, err)
	}

	switch meta.Kind {
	case "Namespace":
		snap.Namespaces = append(snap.Namespaces, ns)
	case "StatefulSet":
		snap.Workloads = append(snap.Workloads, engine.Workload{
			Kind: engine.KindStatefulSet, Namespace: sts.Namespace, Name: sts.Name,
			Selector: sts.Spec.Selector, Template: sts.Spec.Template,
		})
		for r := range *sts.Spec.Replicas {
			// The StatefulSet controller adds these labels to each pod it creates.
			name := fmt.Sprintf("%s-%d", sts.Name, r)
			labels := maps.Clone(sts.Spec.Template.Labels)
			labels["statefulset.kubernetes.io/pod-name"] = name
			labels["apps.kubernetes.io/pod-index"] = strconv.Itoa(int(r))
			snap.Pods = append(snap.Pods, corev1.Pod{
				Namespace: sts.Namespace, Name: name, Labels: labels, Spec: sts.Spec.Template.Spec,
				Status: corev1.PodStatus{
					Phase: corev1.PodRunning, PodIP: fmt.Sprintf("10.244.%d.%d", len(snap.Namespaces), 10+r),
				},
			})
		}
	case "NetworkPolicy":
		snap.Policies = append(snap.Policies, netpol)
	default:
		snap.ClusterPolicies = append(snap.ClusterPolicies, cnp)
	}

	return nil
}

// runProbes evaluates each probe on snap and reports the ones whose answer differs from upstream's.
func runProbes(s *suite.Suite, snap engine.Snapshot, name string, probes []probe) {
	for _, p := range probes {
		clientNS, clientPod, _ := strings.Cut(p.client, "/")
		serverNS, serverPod, _ := strings.Cut(p.server, "/")
		verdict, err := engine.Evaluate(snap, engine.Query{
			Source: podTarget(clientNS, clientPod), Destination: podTarget(serverNS, serverPod), Port: &p.port,
		})
		s.Require().NoError(err, "%s: %s to %s", name, p.client, p.server)
		want := engine.ResultNotReachable
		if p.reachable {
			want = engine.ResultReachable
		}
		s.Equal(want, verdict.Result, "%s: %s to %s on %d/%s", name, p.client, p.server, p.port.Number, p.port.Protocol)
	}
}

// conformanceTest is one upstream test: the fixtures it applies and its steps, in order.
type conformanceTest struct {
	name     string
	fixtures []string
	steps    []conformanceStep
}

// conformanceStep is one upstream t.Run: an optional change to the cluster, then probes.
type conformanceStep struct {
	name   string
	mutate func(snap *engine.Snapshot)
	probes []probe
}

// mutateCNP applies an upstream PatchClusterNetworkPolicy to the snapshot.
func mutateCNP(snap *engine.Snapshot, name string, mutate func(*npav1beta1.ClusterNetworkPolicy)) {
	for i := range snap.ClusterPolicies {
		if snap.ClusterPolicies[i].Name == name {
			mutate(&snap.ClusterPolicies[i])

			return
		}
	}
	panic("no ClusterNetworkPolicy " + name)
}

// setNamespaceLabels applies an upstream PatchNamespace that replaces the labels.
func setNamespaceLabels(snap *engine.Snapshot, name string, labels map[string]string) {
	for i := range snap.Namespaces {
		if snap.Namespaces[i].Name == name {
			snap.Namespaces[i].Labels = labels
		}
	}
}

// deleteNetworkPolicy applies an upstream Delete of a NetworkPolicy.
func deleteNetworkPolicy(snap *engine.Snapshot, namespace, name string) {
	snap.Policies = slices.DeleteFunc(snap.Policies, func(p networkingv1.NetworkPolicy) bool {
		return p.Namespace == namespace && p.Name == name
	})
}

// setRoleLabel applies the upstream SetPodLabel of the conformance-role label, or RemovePodLabel
// when value is empty.
func setRoleLabel(snap *engine.Snapshot, ref, value string) {
	const key = "conformance-role"
	ns, name, _ := strings.Cut(ref, "/")
	for i := range snap.Pods {
		if snap.Pods[i].Namespace == ns && snap.Pods[i].Name == name {
			if value == "" {
				delete(snap.Pods[i].Labels, key)
			} else {
				snap.Pods[i].Labels[key] = value
			}
		}
	}
}

// conformancePodIP returns the IP the loader gave the pod "namespace/name".
func conformancePodIP(snap *engine.Snapshot, ref string) string {
	ns, name, _ := strings.Cut(ref, "/")
	for _, p := range snap.Pods {
		if p.Namespace == ns && p.Name == name {
			return p.Status.PodIP
		}
	}
	panic("no pod " + ref)
}

// runConformance runs every step of each test on its own snapshot.
func runConformance(s *suite.Suite, tests []conformanceTest) {
	for _, t := range tests {
		snap, err := loadConformance(t.fixtures...)
		s.Require().NoError(err, t.name)
		for _, step := range t.steps {
			if step.mutate != nil {
				step.mutate(&snap)
			}
			runProbes(s, snap, t.name+": "+step.name, step.probes)
		}
	}
}

type ConformanceSuite struct {
	suite.Suite
}

func TestConformanceSuite(t *testing.T) {
	t.Parallel()
	suite.Run(t, new(ConformanceSuite))
}

func (s *ConformanceSuite) TestEveryFixtureDecodes() {
	files, err := filepath.Glob(filepath.Join(conformanceDir, "*", "*.yaml"))
	s.Require().NoError(err)
	s.Require().Len(files, 26, "admin_tier, baseline_tier and api_integration fixtures")
	for _, f := range files {
		rel := strings.TrimPrefix(f, conformanceDir+string(filepath.Separator))
		snap, loadErr := loadConformance(rel)
		s.Require().NoError(loadErr, rel)
		if filepath.Dir(rel) != "api_integration" {
			s.NotEmpty(snap.ClusterPolicies, rel)
		}
	}
}

func (s *ConformanceSuite) TestAdminTier() {
	runConformance(&s.Suite, conformanceAdminTier())
}

func (s *ConformanceSuite) TestBaseManifestsWithoutPolicies() {
	snap, err := loadConformance()
	s.Require().NoError(err)
	s.Len(snap.Namespaces, 5)
	s.Len(snap.Workloads, 5)
	s.Len(snap.Pods, 10)

	verdict, err := engine.Evaluate(snap, engine.Query{
		Source:      podTarget("network-policy-conformance-gryffindor", "harry-potter-0"),
		Destination: podTarget("network-policy-conformance-forbidden-forrest", "centaur-0"),
		Port:        tcp(34345),
	})
	s.Require().NoError(err)
	s.Len(verdict.Excluded, 1, "the centaur pods use the host network, which policies never select")

	tcp80 := engine.Port{Number: 80, Protocol: corev1.ProtocolTCP}
	udp53 := engine.Port{Number: 53, Protocol: corev1.ProtocolUDP}
	runProbes(&s.Suite, snap, "no policy", []probe{
		{
			"network-policy-conformance-gryffindor/harry-potter-0",
			"network-policy-conformance-slytherin/draco-malfoy-1",
			tcp80,
			true,
		},
		{
			"network-policy-conformance-hufflepuff/cedric-diggory-1",
			"network-policy-conformance-ravenclaw/luna-lovegood-0",
			udp53,
			true,
		},
	})
}
