package engine

import "maps"

// namespaceNameLabel is set by the API server on every namespace since Kubernetes 1.22, so
// policies can select a namespace by name.
// https://kubernetes.io/docs/concepts/services-networking/network-policies/#targeting-a-namespace-by-its-name
const namespaceNameLabel = "kubernetes.io/metadata.name"

// namespaceLabels returns the labels namespace selectors see for the namespace called name.
//
// The name label is always present, even when the Namespace object is not in the snapshot (its
// read was forbidden, or it exists only in an overlay), because it is derived from the name and
// the API server always sets it. complete is false when the object is missing, so callers know
// that any other label may exist without being visible here.
func (s Snapshot) namespaceLabels(name string) (map[string]string, bool) {
	for _, ns := range s.Namespaces {
		if ns.Name == name {
			lbls := maps.Clone(ns.Labels)
			if lbls == nil {
				lbls = map[string]string{}
			}
			lbls[namespaceNameLabel] = name

			return lbls, true
		}
	}

	return map[string]string{namespaceNameLabel: name}, false
}

// cachedNamespaceLabels is namespaceLabels from the evaluation cache when the namespace is in it,
// without copying the labels for every match. Callers only read the map.
func (s Snapshot) cachedNamespaceLabels(name string) (map[string]string, bool) {
	if s.selectors != nil {
		if lbls, ok := s.selectors.namespaces[name]; ok {
			return lbls, true
		}
	}

	return s.namespaceLabels(name)
}
