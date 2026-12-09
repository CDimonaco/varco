package kube

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/yaml"
	sigsjson "sigs.k8s.io/json"
	npav1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"github.com/CDimonaco/varco/pkg/engine"
)

// policyKind is the apiVersion and kind of a NetworkPolicy, and clusterPolicyKind and
// clusterPolicyKindAlpha those of a ClusterNetworkPolicy, served as v1beta1 and as v1alpha2 with
// the same schema.
const (
	policyKind             = "networking.k8s.io/v1 NetworkPolicy"
	clusterPolicyKind      = "policy.networking.k8s.io/v1beta1 ClusterNetworkPolicy"
	clusterPolicyKindAlpha = "policy.networking.k8s.io/v1alpha2 ClusterNetworkPolicy"
)

// knownKind returns an empty typed object for the apiVersion and kind in key, or nil when varco
// does not evaluate that kind.
func knownKind(key string) any {
	switch key {
	case "v1 Namespace":
		return &corev1.Namespace{}
	case policyKind:
		return &networkingv1.NetworkPolicy{}
	case clusterPolicyKind, clusterPolicyKindAlpha:
		return &npav1beta1.ClusterNetworkPolicy{}
	case "v1 Service":
		return &corev1.Service{}
	case "v1 Pod":
		return &corev1.Pod{}
	case "apps/v1 Deployment":
		return &appsv1.Deployment{}
	case "apps/v1 StatefulSet":
		return &appsv1.StatefulSet{}
	case "apps/v1 DaemonSet":
		return &appsv1.DaemonSet{}
	case "apps/v1 ReplicaSet":
		return &appsv1.ReplicaSet{}
	case "batch/v1 Job":
		return &batchv1.Job{}
	default:
		return nil
	}
}

// sniffBytes is how much of a file the decoder reads to tell YAML from JSON.
const sniffBytes = 4096

// ErrManifest wraps every problem with a -f input: a file that cannot be read, a document that is
// not YAML or JSON, or an object varco does not evaluate.
var ErrManifest = errors.New("invalid manifest")

// ReadManifests decodes the files and directories in paths into an overlay, keeping the input
// order. A directory is read like kubectl apply -f: not recursively, the files ending in .yaml,
// .yml or .json, in name order (docs/cli.md). Objects without a namespace get namespace, the
// -n namespace or the context one. Nothing here talks to the cluster.
func ReadManifests(paths []string, namespace string) (engine.Overlay, error) {
	var files []string
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return engine.Overlay{}, fmt.Errorf("%w: %w", ErrManifest, err)
		}
		if !info.IsDir() {
			files = append(files, path)

			continue
		}
		// os.ReadDir returns the entries sorted by name.
		entries, err := os.ReadDir(path)
		if err != nil {
			return engine.Overlay{}, fmt.Errorf("%w: %w", ErrManifest, err)
		}
		for _, e := range entries {
			if !e.IsDir() && slices.Contains([]string{".yaml", ".yml", ".json"}, filepath.Ext(e.Name())) {
				files = append(files, filepath.Join(path, e.Name()))
			}
		}
	}

	m := manifests{namespace: namespace}
	for _, file := range files {
		if err := m.readFile(file); err != nil {
			return engine.Overlay{}, fmt.Errorf("%w: %s: %w", ErrManifest, file, err)
		}
	}

	o := m.overlay()
	// kubectl apply fails on an input without objects too: an empty overlay would make "nothing
	// changes" look like an answer.
	if len(o.Namespaces)+len(o.Policies)+len(o.ClusterPolicies)+len(o.Services)+len(o.Workloads) == 0 {
		return engine.Overlay{}, fmt.Errorf("%w: no objects found in %s", ErrManifest, strings.Join(paths, ", "))
	}

	return o, nil
}

// manifests collects the decoded objects. policyFields and clusterFields hold, for each policy
// and ClusterNetworkPolicy, the first unknown field of its strict decoding, or "".
type manifests struct {
	namespace     string
	o             engine.Overlay
	policyFields  []string
	clusterFields []string
}

func (m *manifests) readFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	// The decoder kubectl relies on: YAML documents separated by ---, or JSON values one after
	// the other.
	dec := yaml.NewYAMLOrJSONDecoder(f, sniffBytes)
	for doc := 1; ; doc++ {
		var raw json.RawMessage
		decodeErr := dec.Decode(&raw)
		if errors.Is(decodeErr, io.EOF) {
			return nil
		}
		if decodeErr != nil {
			return fmt.Errorf("document %d: %w", doc, decodeErr)
		}
		// An empty document, or one with comments only, decodes to null.
		if len(raw) == 0 || string(raw) == "null" {
			continue
		}
		if addErr := m.add(raw); addErr != nil {
			return fmt.Errorf("document %d: %w", doc, addErr)
		}
	}
}

// add decodes one object, expanding lists as kubectl does.
func (m *manifests) add(raw json.RawMessage) error {
	var head struct {
		APIVersion string            `json:"apiVersion"`
		Kind       string            `json:"kind"`
		Items      []json.RawMessage `json:"items"`
		Metadata   struct {
			Name string `json:"name"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return err
	}
	// kubectl expands a List and any other ...List kind into its items.
	if strings.HasSuffix(head.Kind, "List") {
		for _, item := range head.Items {
			if err := m.add(item); err != nil {
				return err
			}
		}

		return nil
	}

	key := head.APIVersion + " " + head.Kind
	if err := checkObject(key, head.Kind, head.Metadata.Name, raw); err != nil {
		return err
	}

	switch key {
	case "v1 Namespace":
		var n corev1.Namespace
		if err := json.Unmarshal(raw, &n); err != nil {
			return err
		}
		m.o.Namespaces = append(m.o.Namespaces, n)
	case policyKind:
		return m.addPolicy(raw)
	case clusterPolicyKind, clusterPolicyKindAlpha:
		return m.addClusterPolicy(raw)
	case "v1 Service":
		var svc corev1.Service
		if err := json.Unmarshal(raw, &svc); err != nil {
			return err
		}
		svc.Namespace = cmp.Or(svc.Namespace, m.namespace)
		m.o.Services = append(m.o.Services, svc)
	case "v1 Pod":
		var pod struct {
			Metadata metav1.ObjectMeta `json:"metadata"`
			Spec     corev1.PodSpec    `json:"spec"`
		}
		if err := json.Unmarshal(raw, &pod); err != nil {
			return err
		}
		m.o.Workloads = append(m.o.Workloads, engine.Workload{
			Kind: engine.KindPod, Namespace: cmp.Or(pod.Metadata.Namespace, m.namespace), Name: pod.Metadata.Name,
			Template: corev1.PodTemplateSpec{ObjectMeta: pod.Metadata, Spec: pod.Spec},
		})
	case "apps/v1 Deployment", "apps/v1 StatefulSet", "apps/v1 DaemonSet", "apps/v1 ReplicaSet", "batch/v1 Job":
		w, err := decodeWorkload(raw, engine.TargetKind(head.Kind))
		if err != nil {
			return err
		}
		w.Namespace = cmp.Or(w.Namespace, m.namespace)
		m.o.Workloads = append(m.o.Workloads, w)
	default:
		return fmt.Errorf("kind %q of apiVersion %q is not one varco evaluates", head.Kind, head.APIVersion)
	}

	return nil
}

// checkObject rejects what the API server would refuse. An object without a name would also
// collapse with another one when the overlay is applied. A hand-written manifest is decoded as
// strictly as the API server does, so a misspelled or wrongly cased field cannot silently drop
// labels or selectors; policies are checked in addPolicy, where an unknown field means a newer
// API rather than a typo.
func checkObject(key, kind, name string, raw json.RawMessage) error {
	obj := knownKind(key)
	if obj == nil {
		return nil
	}
	if name == "" {
		return fmt.Errorf("%s has no metadata.name", kind)
	}
	if key == policyKind || key == clusterPolicyKind || key == clusterPolicyKindAlpha {
		return nil
	}
	strict, err := sigsjson.UnmarshalStrict(raw, obj)
	if err != nil {
		return err
	}
	if len(strict) > 0 {
		return fmt.Errorf("%s %s: %w", kind, name, strict[0])
	}

	return nil
}

// addPolicy decodes a NetworkPolicy strictly, as for policies read from the cluster: a field this
// release does not know keeps the policy but marks it unsupported (spec edge cases).
func (m *manifests) addPolicy(raw json.RawMessage) error {
	var p networkingv1.NetworkPolicy
	strict, err := sigsjson.UnmarshalStrict(raw, &p)
	if err != nil {
		return err
	}
	p.Namespace = cmp.Or(p.Namespace, m.namespace)
	field := ""
	if len(strict) > 0 {
		// A key given twice is a malformed manifest, not a field of a newer API.
		if dup := slices.IndexFunc(strict, func(e error) bool {
			return strings.HasPrefix(e.Error(), "duplicate field")
		}); dup >= 0 {
			return fmt.Errorf("NetworkPolicy %s: %w", p.Name, strict[dup])
		}
		field = unknownField(strict[0])
	}
	m.o.Policies = append(m.o.Policies, p)
	m.policyFields = append(m.policyFields, field)

	return nil
}

// addClusterPolicy decodes a ClusterNetworkPolicy strictly, as storeClusterPolicies does for the
// cluster's: a field this release does not know in the spec keeps the policy but marks it
// unsupported. A field it does not know anywhere else, such as a misspelled metadata, is an input
// error as for the other kinds. The policy is cluster-scoped, so a namespace in the manifest is
// ignored, as the API server does.
func (m *manifests) addClusterPolicy(raw json.RawMessage) error {
	var p npav1beta1.ClusterNetworkPolicy
	strict, err := sigsjson.UnmarshalStrict(raw, &p)
	if err != nil {
		return err
	}
	p.Namespace = ""
	// Every error counts: a typo outside the spec, or a key given twice, must not hide behind an
	// unknown spec field that comes first.
	for _, e := range strict {
		if strings.HasPrefix(e.Error(), "duplicate field") || !strings.HasPrefix(unknownField(e), "spec.") {
			return fmt.Errorf("ClusterNetworkPolicy %s: %w", p.Name, e)
		}
	}
	field := ""
	if len(strict) > 0 {
		field = unknownField(strict[0])
	}
	m.o.ClusterPolicies = append(m.o.ClusterPolicies, p)
	m.clusterFields = append(m.clusterFields, field)

	return nil
}

// overlay returns the decoded objects. A policy given twice is replaced by the later one when the
// overlay is applied, so only the last one's unknown field is reported.
func (m *manifests) overlay() engine.Overlay {
	o := m.o
	for i, p := range o.Policies {
		replaced := slices.ContainsFunc(o.Policies[i+1:], func(later networkingv1.NetworkPolicy) bool {
			return later.Namespace == p.Namespace && later.Name == p.Name
		})
		if m.policyFields[i] != "" && !replaced {
			o.Unsupported = append(o.Unsupported, engine.UnsupportedPolicy{
				Namespace: p.Namespace, Name: p.Name, Field: m.policyFields[i],
			})
		}
	}
	// A ClusterNetworkPolicy's entry has no namespace, which marks it as cluster-scoped.
	for i, p := range o.ClusterPolicies {
		replaced := slices.ContainsFunc(o.ClusterPolicies[i+1:], func(later npav1beta1.ClusterNetworkPolicy) bool {
			return later.Name == p.Name
		})
		if m.clusterFields[i] != "" && !replaced {
			o.Unsupported = append(o.Unsupported, engine.UnsupportedPolicy{Name: p.Name, Field: m.clusterFields[i]})
		}
	}

	return o
}
