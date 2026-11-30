package engine_test

import (
	"net/netip"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/CDimonaco/varco/pkg/engine"
)

// Builders shared by the engine suites. They produce the smallest objects the engine reads.

func namespace(name string, labels map[string]string) corev1.Namespace {
	return corev1.Namespace{Name: name, Labels: labels}
}

func containerPort(name string, number int32, protocol corev1.Protocol) corev1.ContainerPort {
	return corev1.ContainerPort{Name: name, ContainerPort: number, Protocol: protocol}
}

// runningPod returns a pod in phase Running with an IP, the only kind NetworkPolicies apply to.
func runningPod(ns, name, ip string, labels map[string]string, ports ...corev1.ContainerPort) corev1.Pod {
	return corev1.Pod{
		Namespace: ns, Name: name, Labels: labels,
		Spec:   corev1.PodSpec{Containers: []corev1.Container{{Name: "main", Ports: ports}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: ip},
	}
}

func netpol(ns, name string, podSelector map[string]string) networkingv1.NetworkPolicy {
	return networkingv1.NetworkPolicy{
		Namespace: ns, Name: name,
		Spec: networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{MatchLabels: podSelector}},
	}
}

// withIngress sets the ingress rules and declares the Ingress policy type, like the upstream
// SetSpecIngressRules builder.
func withIngress(
	p networkingv1.NetworkPolicy,
	rules ...networkingv1.NetworkPolicyIngressRule,
) networkingv1.NetworkPolicy {
	p.Spec.Ingress = append([]networkingv1.NetworkPolicyIngressRule{}, rules...)
	p.Spec.PolicyTypes = append(p.Spec.PolicyTypes, networkingv1.PolicyTypeIngress)

	return p
}

// withEgress sets the egress rules and declares the Egress policy type.
func withEgress(
	p networkingv1.NetworkPolicy,
	rules ...networkingv1.NetworkPolicyEgressRule,
) networkingv1.NetworkPolicy {
	p.Spec.Egress = append([]networkingv1.NetworkPolicyEgressRule{}, rules...)
	p.Spec.PolicyTypes = append(p.Spec.PolicyTypes, networkingv1.PolicyTypeEgress)

	return p
}

func podPeer(labels map[string]string) networkingv1.NetworkPolicyPeer {
	return networkingv1.NetworkPolicyPeer{PodSelector: &metav1.LabelSelector{MatchLabels: labels}}
}

func nsPeer(labels map[string]string) networkingv1.NetworkPolicyPeer {
	return networkingv1.NetworkPolicyPeer{NamespaceSelector: &metav1.LabelSelector{MatchLabels: labels}}
}

func ipPeer(cidr string, except ...string) networkingv1.NetworkPolicyPeer {
	return networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: cidr, Except: except}}
}

func numberedPort(protocol corev1.Protocol, number int32) networkingv1.NetworkPolicyPort {
	port := intstr.FromInt32(number)

	return networkingv1.NetworkPolicyPort{Protocol: &protocol, Port: &port}
}

func namedPort(name string) networkingv1.NetworkPolicyPort {
	port := intstr.FromString(name)

	return networkingv1.NetworkPolicyPort{Port: &port}
}

func podTarget(ns, name string) engine.Target {
	return engine.Target{Kind: engine.KindPod, Namespace: ns, Name: name}
}

func externalTarget(cidr string) engine.Target {
	return engine.Target{Kind: engine.KindExternal, CIDR: netip.MustParsePrefix(cidr)}
}

func tcp(number int32) *engine.Port {
	return &engine.Port{Number: number, Protocol: corev1.ProtocolTCP}
}

// deployment returns a Deployment workload whose template carries labels.
func deployment(ns, name string, labels map[string]string) engine.Workload {
	tmpl := runningPod(ns, name, "", labels)

	return engine.Workload{
		Kind: engine.KindDeployment, Namespace: ns, Name: name,
		Selector: &metav1.LabelSelector{MatchLabels: labels},
		Template: corev1.PodTemplateSpec{ObjectMeta: tmpl.ObjectMeta, Spec: tmpl.Spec},
	}
}

func mustAddr(ip string) netip.Addr {
	return netip.MustParseAddr(ip)
}

// nameLabel is the label the API server sets on every namespace.
const nameLabel = "kubernetes.io/metadata.name"

func fromPeers(peers ...networkingv1.NetworkPolicyPeer) networkingv1.NetworkPolicyIngressRule {
	return networkingv1.NetworkPolicyIngressRule{From: peers}
}

func toPeers(peers ...networkingv1.NetworkPolicyPeer) networkingv1.NetworkPolicyEgressRule {
	return networkingv1.NetworkPolicyEgressRule{To: peers}
}

func intPort(number int32) networkingv1.NetworkPolicyPort {
	port := intstr.FromInt32(number)

	return networkingv1.NetworkPolicyPort{Port: &port}
}

func protocolOnly(protocol corev1.Protocol) networkingv1.NetworkPolicyPort {
	return networkingv1.NetworkPolicyPort{Protocol: &protocol}
}
