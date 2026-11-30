package engine

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	npav1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"
)

// resolution is a target turned into the pod groups the evaluation runs on.
type resolution struct {
	groups   []PodGroup
	excluded []ExcludedPod
	// ports holds, per group ID, the destination port on that group's pods. It differs from the
	// query port only behind a Service.
	ports map[string]Port
	// podPort is the translated Service port when every group agrees on it.
	podPort *Port
	// undetermined explains why the target's pods cannot be known, for example a forbidden pod
	// list. The verdict is then undetermined without evaluating policies.
	undetermined string
	warnings     []string
}

// member is one pod, real or built from a template, before grouping.
type member struct {
	name   string
	ips    []netip.Addr
	labels map[string]string
	ports  []corev1.ContainerPort
}

// grouping carries what groupMembers needs besides the pods: the prefix of group IDs, which
// says the side, and the ipBlock ranges that can tell pods apart.
type grouping struct {
	prefix string
	blocks []netip.Prefix
}

// resolve turns t into pod groups. port is the query port, translated per group when t is a
// Service. It fails with ErrTargetNotFound when the object is not in the snapshot.
func resolve(snap Snapshot, t Target, port Port, g grouping) (resolution, error) {
	switch t.Kind {
	case KindExternal:
		group := PodGroup{ID: g.prefix + t.CIDR.String(), Origin: OriginExternal, CIDR: t.CIDR}

		return resolution{groups: []PodGroup{group}, ports: map[string]Port{group.ID: port}}, nil
	case KindService:
		return resolveService(snap, t, port, g)
	case KindPod, KindDeployment, KindStatefulSet, KindDaemonSet, KindReplicaSet, KindJob:
		return resolveWorkload(snap, t, port, g)
	default:
		return resolution{}, fmt.Errorf("%w: unknown target kind %q", ErrInvalidQuery, t.Kind)
	}
}

// resolveWorkload resolves a pod or a pod controller. A controller's pods are the pods of its
// namespace matching its selector, as kubectl and the controllers themselves find them. A target
// with no eligible pod is evaluated on one pod built from its template, marked not deployed; the
// excluded pods are still listed.
func resolveWorkload(snap Snapshot, t Target, port Port, g grouping) (resolution, error) {
	// An overlay workload is evaluated on its template, whatever pods run, so a
	// forbidden pod read does not matter either. Only the origins ApplyOverlay sets are valid.
	if w := findWorkload(snap, t); w != nil {
		switch {
		// A workload marked new whose cluster read was forbidden may already run with other
		// pods: its template alone does not say which pods exist.
		case w.Origin == OriginNotDeployed && snap.objectForbidden(t):
			return resolution{undetermined: fmt.Sprintf(
				"the %s %s/%s could not be read, so whether it already runs, and with which pods, is unknown",
				t.Kind, t.Namespace, t.Name)}, nil
		case w.Origin == OriginAfterRollout, w.Origin == OriginNotDeployed:
			return fromTemplate(t, *w, w.Origin, port, g), nil
		case w.Origin != "":
			return resolution{}, fmt.Errorf("%w: workload %s/%s has origin %q",
				ErrInvalidQuery, t.Namespace, t.Name, w.Origin)
		}
	}
	if snap.hasGap(t.Namespace, "Pod") {
		return resolution{undetermined: fmt.Sprintf("the pods in namespace %s could not be read", t.Namespace)}, nil
	}

	pods, workload, err := workloadPods(snap, t)
	if err != nil {
		return resolution{}, err
	}

	res := resolution{ports: map[string]Port{}}
	members, excluded := eligible(pods)
	res.excluded = excluded
	switch {
	case len(members) > 0:
		res.groups = groupMembers(t.Namespace, members, OriginRunning, g)
	case workload == nil:
		// An excluded pod target has no template to fall back to.
	default:
		tmpl := fromTemplate(t, *workload, OriginNotDeployed, port, g)
		res.groups, res.excluded = tmpl.groups, append(res.excluded, tmpl.excluded...)
	}
	for _, group := range res.groups {
		res.ports[group.ID] = port
	}

	return res, nil
}

// fromTemplate resolves a workload to one pod built from its template, named after the workload.
func fromTemplate(t Target, w Workload, origin Origin, port Port, g grouping) resolution {
	res := resolution{ports: map[string]Port{}}
	// varco: a template on the host network gives pods NetworkPolicies do not apply to.
	if w.Template.Spec.HostNetwork {
		res.excluded = []ExcludedPod{{Pod: t.Namespace + "/" + t.Name, Reason: ExcludedHostNetwork}}

		return res
	}
	res.groups = groupMembers(t.Namespace, []member{{
		name: t.Name, labels: w.Template.Labels, ports: containerPorts(w.Template.Spec),
	}}, origin, g)
	for _, group := range res.groups {
		res.ports[group.ID] = port
	}

	return res
}

// findWorkload returns the snapshot's Workload t names, or nil.
func findWorkload(snap Snapshot, t Target) *Workload {
	for i, w := range snap.Workloads {
		if w.Kind == t.Kind && w.Namespace == t.Namespace && w.Name == t.Name {
			return &snap.Workloads[i]
		}
	}

	return nil
}

// workloadPods finds the target's pods, and its Workload when the snapshot has one. A pod target
// is the pod of that name; a controller's pods match its selector.
func workloadPods(snap Snapshot, t Target) ([]corev1.Pod, *Workload, error) {
	workload := findWorkload(snap, t)

	var pods []corev1.Pod
	switch {
	case t.Kind == KindPod:
		for _, p := range snap.Pods {
			if p.Namespace == t.Namespace && p.Name == t.Name {
				pods = append(pods, p)
			}
		}
	case workload != nil:
		var err error
		if pods, err = podsMatching(snap, t.Namespace, workload.Selector); err != nil {
			return nil, nil, fmt.Errorf("%w: selector of %s/%s: %w", ErrInvalidQuery, t.Kind, t.Name, err)
		}
	}
	if len(pods) == 0 && workload == nil {
		return nil, nil, fmt.Errorf("%w: %s %s/%s", ErrTargetNotFound, t.Kind, t.Namespace, t.Name)
	}

	return pods, workload, nil
}

// resolveService resolves a Service to the pods its selector selects and translates the query
// port, a Service port, to the target port on each group's pods.
func resolveService(snap Snapshot, t Target, port Port, g grouping) (resolution, error) {
	idx := slices.IndexFunc(snap.Services, func(s corev1.Service) bool {
		return s.Namespace == t.Namespace && s.Name == t.Name
	})
	if idx < 0 {
		return resolution{}, fmt.Errorf("%w: Service %s/%s", ErrTargetNotFound, t.Namespace, t.Name)
	}
	svc := snap.Services[idx]

	servicePort, ok := findServicePort(svc, port)
	if !ok {
		return resolution{}, fmt.Errorf("%w: Service %s/%s has no port %d/%s",
			ErrInvalidQuery, t.Namespace, t.Name, port.Number, port.Protocol)
	}

	// varco: a Service without selector has hand-managed endpoints this release does not read.
	if len(svc.Spec.Selector) == 0 {
		return resolution{undetermined: fmt.Sprintf(
			"Service %s/%s has no selector, so its pods are not known", t.Namespace, t.Name)}, nil
	}
	if snap.hasGap(t.Namespace, "Pod") {
		return resolution{undetermined: fmt.Sprintf("the pods in namespace %s could not be read", t.Namespace)}, nil
	}

	pods, err := podsMatching(snap, t.Namespace, &metav1.LabelSelector{MatchLabels: svc.Spec.Selector})
	if err != nil {
		return resolution{}, fmt.Errorf("%w: selector of Service %s/%s: %w", ErrInvalidQuery, t.Namespace, t.Name, err)
	}
	members, excluded := eligible(pods)
	res := resolution{excluded: excluded, ports: map[string]Port{}}

	groups := groupMembers(t.Namespace, members, OriginRunning, g)
	// The template pods of overlay workloads stand for the pods they roll out, so
	// the Service selects them as it would select those pods.
	for _, w := range snap.Workloads {
		if w.Origin == "" || w.Namespace != t.Namespace {
			continue
		}
		selected, matchErr := selectorMatches(&metav1.LabelSelector{MatchLabels: svc.Spec.Selector}, w.Template.Labels)
		if matchErr != nil {
			return resolution{}, fmt.Errorf("%w: selector of Service %s/%s: %w",
				ErrInvalidQuery, t.Namespace, t.Name, matchErr)
		}
		if selected {
			tmpl := fromTemplate(Target{Kind: w.Kind, Namespace: w.Namespace, Name: w.Name}, w, w.Origin, port, g)
			groups = append(groups, tmpl.groups...)
			res.excluded = append(res.excluded, tmpl.excluded...)
		}
	}
	for _, group := range groups {
		number, exposed := targetPort(servicePort, port.Protocol, group.Ports)
		if !exposed {
			// The Service has no endpoint on these pods: they do not expose the named port.
			res.warnings = append(res.warnings, fmt.Sprintf(
				"pods %s do not expose target port %s/%s of Service %s/%s and receive no traffic from it",
				group.ID, servicePort.TargetPort.String(), port.Protocol, t.Namespace, t.Name))

			continue
		}
		res.groups = append(res.groups, group)
		res.ports[group.ID] = Port{Number: number, Protocol: port.Protocol}
	}

	res.podPort = commonPort(res)
	if res.podPort == nil && len(res.groups) > 1 {
		res.warnings = append(res.warnings, fmt.Sprintf(
			"Service %s/%s port %d maps to different pod ports on different pods", t.Namespace, t.Name, port.Number))
	}

	return res, nil
}

// findServicePort finds the Service port with the query's number and protocol. A Service port
// without protocol means TCP (API reference, ServicePort.protocol).
func findServicePort(svc corev1.Service, port Port) (corev1.ServicePort, bool) {
	for _, sp := range svc.Spec.Ports {
		protocol := sp.Protocol
		if protocol == "" {
			protocol = corev1.ProtocolTCP
		}
		if sp.Port == port.Number && protocol == port.Protocol {
			return sp, true
		}
	}

	return corev1.ServicePort{}, false
}

// targetPort resolves a Service port's targetPort on pods exposing ports. A named target port
// is the container port with that name and the Service port's protocol, as the endpoints
// controller resolves it. An unset targetPort means the same number as the Service port (API
// reference, ServicePort.targetPort).
func targetPort(sp corev1.ServicePort, protocol corev1.Protocol, ports []corev1.ContainerPort) (int32, bool) {
	switch {
	case sp.TargetPort.Type == intstr.String:
		for _, cp := range ports {
			if cp.Name == sp.TargetPort.StrVal && containerProtocol(cp) == protocol {
				return cp.ContainerPort, true
			}
		}

		return 0, false
	case sp.TargetPort.IntVal == 0:
		return sp.Port, true
	default:
		return sp.TargetPort.IntVal, true
	}
}

func commonPort(res resolution) *Port {
	var common *Port
	for _, g := range res.groups {
		p := res.ports[g.ID]
		if common != nil && *common != p {
			return nil
		}
		common = &p
	}

	return common
}

func podsMatching(snap Snapshot, namespace string, sel *metav1.LabelSelector) ([]corev1.Pod, error) {
	var pods []corev1.Pod
	for _, p := range snap.Pods {
		if p.Namespace != namespace {
			continue
		}
		ok, err := snap.selectorMatches(sel, p.Labels)
		if err != nil {
			return nil, err
		}
		if ok {
			pods = append(pods, p)
		}
	}

	return pods, nil
}

// eligible splits pods into those NetworkPolicies apply to and those they do not. varco (spec
// edge cases): pods on the host network share the node's network namespace, pods without an IP
// have no address to filter yet, and terminated pods take no traffic.
func eligible(pods []corev1.Pod) ([]member, []ExcludedPod) {
	var members []member
	var excluded []ExcludedPod
	for _, p := range pods {
		ref := p.Namespace + "/" + p.Name
		ips := podIPs(p.Status)
		switch {
		case p.Spec.HostNetwork:
			excluded = append(excluded, ExcludedPod{Pod: ref, Reason: ExcludedHostNetwork})
		case p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed:
			excluded = append(excluded, ExcludedPod{Pod: ref, Reason: ExcludedTerminated})
		case len(ips) == 0:
			excluded = append(excluded, ExcludedPod{Pod: ref, Reason: ExcludedNoIP})
		default:
			members = append(members, member{name: p.Name, ips: ips, labels: p.Labels, ports: containerPorts(p.Spec)})
		}
	}

	return members, excluded
}

// podIPs returns every address of a pod: status.podIPs, which lists both families on a
// dual-stack pod, or status.podIP alone on clusters that do not fill podIPs.
func podIPs(status corev1.PodStatus) []netip.Addr {
	var ips []netip.Addr
	for _, ip := range status.PodIPs {
		if addr, err := netip.ParseAddr(ip.IP); err == nil {
			ips = append(ips, addr.Unmap())
		}
	}
	if addr, err := netip.ParseAddr(status.PodIP); err == nil && !slices.Contains(ips, addr.Unmap()) {
		ips = append(ips, addr.Unmap())
	}

	return ips
}

// containerPorts returns the ports of the pod's containers, including native sidecars (init
// containers with restartPolicy Always), which run for the pod's whole life and can serve traffic.
func containerPorts(spec corev1.PodSpec) []corev1.ContainerPort {
	var ports []corev1.ContainerPort
	for _, c := range spec.InitContainers {
		if c.RestartPolicy != nil && *c.RestartPolicy == corev1.ContainerRestartPolicyAlways {
			ports = append(ports, c.Ports...)
		}
	}
	for _, c := range spec.Containers {
		ports = append(ports, c.Ports...)
	}

	return ports
}

// groupMembers groups pods that necessarily get the same verdict: same labels, same
// container ports, and inside the same ipBlocks among every ipBlock in the snapshot's policies.
// Grouping on every ipBlock rather than only the relevant ones can only split groups further,
// never merge pods with different verdicts.
func groupMembers(namespace string, members []member, origin Origin, g grouping) []PodGroup {
	slices.SortFunc(members, func(a, b member) int { return cmp.Compare(a.name, b.name) })
	index := map[string]int{}
	var groups []PodGroup
	for _, m := range members {
		key := groupKey(m, g.blocks)
		if i, ok := index[key]; ok {
			groups[i].Pods = append(groups[i].Pods, PodRef{Name: m.name, IPs: m.ips})

			continue
		}
		index[key] = len(groups)
		groups = append(groups, PodGroup{
			ID: g.prefix + namespace + "/" + m.name, Namespace: namespace, Labels: maps.Clone(m.labels),
			Ports: m.ports, Pods: []PodRef{{Name: m.name, IPs: m.ips}}, Origin: origin,
		})
	}

	return groups
}

func groupKey(m member, blocks []netip.Prefix) string {
	var b strings.Builder
	b.WriteString(labelString(m.labels))
	b.WriteByte('|')
	ports := slices.Clone(m.ports)
	slices.SortFunc(ports, func(x, y corev1.ContainerPort) int {
		return cmp.Or(cmp.Compare(x.Name, y.Name), cmp.Compare(x.ContainerPort, y.ContainerPort),
			cmp.Compare(x.Protocol, y.Protocol))
	})
	for _, p := range ports {
		fmt.Fprintf(&b, "%s:%d/%s,", p.Name, p.ContainerPort, containerProtocol(p))
	}
	// One bit per address and range: dual-stack pods are told apart on either family.
	for _, ip := range m.ips {
		b.WriteByte('|')
		for _, block := range blocks {
			if block.Contains(ip) {
				b.WriteByte('1')
			} else {
				b.WriteByte('0')
			}
		}
	}

	return b.String()
}

// labelString renders labels sorted by key, as "k1=v1,k2=v2".
func labelString(labels map[string]string) string {
	keys := slices.Sorted(maps.Keys(labels))
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+labels[k])
	}

	return strings.Join(parts, ",")
}

// ipBlockRanges collects the CIDRs and except ranges of every ipBlock in the snapshot's
// NetworkPolicies and every networks CIDR of its ClusterNetworkPolicies: the ranges that can tell
// two pods with the same labels apart.
func ipBlockRanges(snap Snapshot) []netip.Prefix {
	var ranges []netip.Prefix
	add := func(peers []networkingv1.NetworkPolicyPeer) {
		for _, peer := range peers {
			if peer.IPBlock == nil {
				continue
			}
			if cidr, excepts, ok := parseIPBlock(*peer.IPBlock); ok {
				ranges = append(ranges, cidr)
				ranges = append(ranges, excepts...)
			}
		}
	}
	for _, p := range snap.Policies {
		for _, r := range p.Spec.Ingress {
			add(r.From)
		}
		for _, r := range p.Spec.Egress {
			add(r.To)
		}
	}
	for _, p := range snap.ClusterPolicies {
		ranges = append(ranges, networkRanges(p.Spec.Egress)...)
	}
	return ranges
}

// networkRanges collects the CIDRs of the networks peers of ClusterNetworkPolicy egress rules.
func networkRanges(rules []npav1beta1.ClusterNetworkPolicyEgressRule) []netip.Prefix {
	var ranges []netip.Prefix
	for _, r := range rules {
		for _, peer := range r.To {
			for _, n := range peer.Networks {
				if cidr, err := netip.ParsePrefix(string(n)); err == nil {
					ranges = append(ranges, cidr.Masked())
				}
			}
		}
	}

	return ranges
}
