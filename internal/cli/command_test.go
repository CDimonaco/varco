package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/suite"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	npav1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"github.com/CDimonaco/varco/internal/cli"
	"github.com/CDimonaco/varco/internal/kube/kubetest"
)

//nolint:gochecknoglobals // the standard golden-file flag
var update = flag.Bool("update", false, "rewrite the golden files in testdata/")

type CommandSuite struct {
	suite.Suite
}

func TestCommandSuite(t *testing.T) {
	t.Parallel()
	suite.Run(t, new(CommandSuite))
}

// result is one run of the command.
type result struct {
	code           int
	stdout, stderr string
}

func run(name string, c *kubetest.Cluster, args ...string) result {
	var stdout, stderr bytes.Buffer
	code := cli.Run(name, args, &stdout, &stderr, c.Run)

	return result{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

// shop is the cluster of the golden cases: a frontend Deployment and a backend Service in front
// of two backend pods, all in namespace shop, and an empty namespace web.
func shop(policies ...networkingv1.NetworkPolicy) *kubetest.Cluster {
	front := map[string]string{"app": "frontend"}
	back := map[string]string{"app": "backend"}
	http := corev1.ContainerPort{Name: "http", ContainerPort: 8080, Protocol: corev1.ProtocolTCP}
	pod := func(name, ip string, labels map[string]string, ports ...corev1.ContainerPort) any {
		return corev1.Pod{
			Namespace: "shop", Name: name, Labels: labels,
			Spec:   corev1.PodSpec{Containers: []corev1.Container{{Name: "main", Ports: ports}}},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: ip},
		}
	}
	deployment := func(name string, labels map[string]string) any {
		return appsv1.Deployment{
			Namespace: "shop", Name: name,
			Spec: appsv1.DeploymentSpec{
				Selector: &metav1.LabelSelector{MatchLabels: labels},
				Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}},
			},
		}
	}
	items := make([]any, 0, len(policies))
	for _, p := range policies {
		items = append(items, p)
	}

	return &kubetest.Cluster{
		Context: "kind-dev", Cluster: "kind-dev", Namespace: "shop",
		Objects: map[string]map[string][]any{
			"namespaces": {"": {
				corev1.Namespace{Name: "shop"},
				corev1.Namespace{Name: "web"},
			}},
			"pods": {"shop": {
				pod("frontend-1", "10.0.0.1", front), pod("frontend-2", "10.0.0.2", front),
				pod("backend-1", "10.0.0.11", back, http), pod("backend-2", "10.0.0.12", back, http),
			}},
			"networkpolicies": {"shop": items},
			"deployments":     {"shop": {deployment("frontend", front), deployment("backend", back)}},
			"services": {"shop": {corev1.Service{
				Namespace: "shop", Name: "backend",
				Spec: corev1.ServiceSpec{Selector: back, Ports: []corev1.ServicePort{
					{Port: 80, Protocol: corev1.ProtocolTCP, TargetPort: intstr.FromString("http")},
				}},
			}}},
		},
	}
}

// cnpResource is the ClusterNetworkPolicy resource kubectl reads first.
const cnpResource = "clusternetworkpolicies.v1beta1.policy.networking.k8s.io"

// withCluster installs the Network Policy API on c with the given ClusterNetworkPolicies.
func withCluster(c *kubetest.Cluster, policies ...npav1beta1.ClusterNetworkPolicy) *kubetest.Cluster {
	items := make([]any, 0, len(policies))
	for _, p := range policies {
		items = append(items, p)
	}
	c.Objects[cnpResource] = map[string][]any{"": items}

	return c
}

// adminIngress is an Admin tier ClusterNetworkPolicy on the backend pods with one ingress rule
// for traffic from the frontend pods.
func adminIngress(
	name string,
	priority int32,
	rule string,
	action npav1beta1.ClusterNetworkPolicyRuleAction,
) npav1beta1.ClusterNetworkPolicy {
	return npav1beta1.ClusterNetworkPolicy{
		Name: name,
		Spec: npav1beta1.ClusterNetworkPolicySpec{
			Tier: npav1beta1.AdminTier, Priority: priority,
			Subject: npav1beta1.ClusterNetworkPolicySubject{Pods: &npav1beta1.NamespacedPod{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "backend"}},
			}},
			Ingress: []npav1beta1.ClusterNetworkPolicyIngressRule{{
				Name: rule, Action: action,
				From: []npav1beta1.ClusterNetworkPolicyIngressPeer{{Pods: &npav1beta1.NamespacedPod{
					PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "frontend"}},
				}}},
			}},
		},
	}
}

// adminEgress is an Admin tier ClusterNetworkPolicy on the frontend pods with one egress rule for
// traffic to the backend pods, or to the nodes when nodes is set.
func adminEgress(
	name string,
	priority int32,
	rule string,
	action npav1beta1.ClusterNetworkPolicyRuleAction,
	nodes *metav1.LabelSelector,
) npav1beta1.ClusterNetworkPolicy {
	peer := npav1beta1.ClusterNetworkPolicyEgressPeer{Pods: &npav1beta1.NamespacedPod{
		PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "backend"}},
	}}
	if nodes != nil {
		peer = npav1beta1.ClusterNetworkPolicyEgressPeer{Nodes: nodes}
	}

	return npav1beta1.ClusterNetworkPolicy{
		Name: name,
		Spec: npav1beta1.ClusterNetworkPolicySpec{
			Tier: npav1beta1.AdminTier, Priority: priority,
			Subject: npav1beta1.ClusterNetworkPolicySubject{Pods: &npav1beta1.NamespacedPod{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "frontend"}},
			}},
			Egress: []npav1beta1.ClusterNetworkPolicyEgressRule{{
				Name: rule, Action: action, To: []npav1beta1.ClusterNetworkPolicyEgressPeer{peer},
			}},
		},
	}
}

// tcpOnly is a ClusterNetworkPolicy protocol list of the TCP ports from to to. The API rejects a
// range of one port, so that is a number.
func tcpOnly(from, to int32) []npav1beta1.ClusterNetworkPolicyProtocol {
	port := &npav1beta1.Port{Number: from}
	if from != to {
		port = &npav1beta1.Port{Range: &npav1beta1.PortRange{Start: from, End: to}}
	}

	return []npav1beta1.ClusterNetworkPolicyProtocol{{
		TCP: &npav1beta1.ClusterNetworkPolicyProtocolTCP{DestinationPort: port},
	}}
}

func policy(name string, selector map[string]string) networkingv1.NetworkPolicy {
	return networkingv1.NetworkPolicy{
		Namespace: "shop", Name: name,
		Spec: networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{MatchLabels: selector}},
	}
}

func allowFrontendOn8080() networkingv1.NetworkPolicy {
	p := policy("allow-frontend", map[string]string{"app": "backend"})
	port := intstr.FromInt32(8080)
	p.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}
	p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{
		{
			From: []networkingv1.NetworkPolicyPeer{
				{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "frontend"}}},
			},
			Ports: []networkingv1.NetworkPolicyPort{{Port: &port}},
		},
	}

	return p
}

// allowFrontendOnPorts lets the frontend into the backend on 8080 and 9090 and on the range
// 30000-30010.
func allowFrontendOnPorts() networkingv1.NetworkPolicy {
	p := allowFrontendOn8080()
	p.Name = "allow-frontend-ports"
	port9090, port30000, end := intstr.FromInt32(9090), intstr.FromInt32(30000), int32(30010)
	p.Spec.Ingress[0].Ports = append(
		p.Spec.Ingress[0].Ports,
		networkingv1.NetworkPolicyPort{
			Port: &port9090,
		},
		networkingv1.NetworkPolicyPort{Port: &port30000, EndPort: &end},
	)

	return p
}

// splitPorts opens 8080 and 9090 on the frontend's egress and 8080 and 9443 on the backend's
// ingress, so the pair, egress and ingress sets all differ.
func splitPorts() []networkingv1.NetworkPolicy {
	ingress := allowFrontendOn8080()
	port9443 := intstr.FromInt32(9443)
	ingress.Spec.Ingress[0].Ports = append(
		ingress.Spec.Ingress[0].Ports,
		networkingv1.NetworkPolicyPort{Port: &port9443},
	)
	egress := policy("frontend-egress", map[string]string{"app": "frontend"})
	port8080, port9090 := intstr.FromInt32(8080), intstr.FromInt32(9090)
	egress.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}
	egress.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{{Ports: []networkingv1.NetworkPolicyPort{
		{Port: &port8080}, {Port: &port9090},
	}}}

	return []networkingv1.NetworkPolicy{ingress, egress}
}

// denyCanary isolates backend pods labelled track=canary and allows them nothing.
func denyCanary() networkingv1.NetworkPolicy {
	p := policy("deny-canary", map[string]string{"track": "canary"})
	p.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}

	return p
}

// fromTeamBatch lets pods of namespaces labelled team=batch into the backend.
func fromTeamBatch() networkingv1.NetworkPolicy {
	p := policy("from-team-batch", map[string]string{"app": "backend"})
	p.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}
	p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{
		{NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "batch"}}},
	}}}

	return p
}

func denyIngress() networkingv1.NetworkPolicy {
	p := policy("default-deny", nil)
	p.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}

	return p
}

func dnsOnlyEgress() networkingv1.NetworkPolicy {
	p := policy("frontend-dns-only", map[string]string{"app": "frontend"})
	udp, port := corev1.ProtocolUDP, intstr.FromInt32(53)
	p.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}
	p.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{
		{Ports: []networkingv1.NetworkPolicyPort{{Protocol: &udp, Port: &port}}},
	}

	return p
}

// goldenCase is one command line against one cluster, run in text and JSON.
type goldenCase struct {
	name    string
	cluster func() *kubetest.Cluster
	args    []string
	code    int
}

func goldenCases() []goldenCase {
	frontToService := []string{"can-reach", "deploy/frontend", "svc/backend", "-n", "shop", "--port", "80"}
	toBackendPorts := []string{"can-reach", "deploy/frontend", "deploy/backend", "-n", "shop"}

	return []goldenCase{
		// The reachable ports, without --port.
		{"ports-listed", func() *kubetest.Cluster { return shop(allowFrontendOnPorts()) }, toBackendPorts, 0},
		{"ports-all", func() *kubetest.Cluster { return shop() }, toBackendPorts, 0},
		{"ports-none", func() *kubetest.Cluster { return shop(denyIngress()) }, toBackendPorts, 1},
		{"ports-both-sides", func() *kubetest.Cluster { return shop(splitPorts()...) }, toBackendPorts, 0},
		{"ports-self", func() *kubetest.Cluster { return shop(denyIngress()) },
			[]string{"can-reach", "pod/backend-1", "pod/backend-1", "-n", "shop"}, 0},
		{"ports-service-to-service", func() *kubetest.Cluster { return shop() },
			[]string{"can-reach", "svc/backend", "svc/backend", "-n", "shop"}, 2},
		// Before and after an overlay, exit code from after.
		{"overlay-replace", func() *kubetest.Cluster { return shop(allowFrontendOn8080()) },
			append(slices.Clone(frontToService), "-f", "testdata/manifests/close-allow-frontend.yaml"), 1},
		{"overlay-without-policy", func() *kubetest.Cluster { return shop(denyIngress()) },
			append(slices.Clone(frontToService), "--without-policy", "shop/default-deny"), 0},
		{"overlay-new-workload", func() *kubetest.Cluster { return shop(denyIngress()) },
			[]string{"can-reach", "deploy/frontend", "deploy/api", "-n", "shop", "--port", "8080",
				"-f", "testdata/manifests/new-api"}, 0},
		// A rollout: the running pods before, one pod from the new template after.
		{"overlay-after-rollout", func() *kubetest.Cluster { return shop(denyCanary()) },
			[]string{"can-reach", "deploy/frontend", "deploy/backend", "-n", "shop", "--port", "8080",
				"-f", "testdata/manifests/backend-canary.yaml"}, 1},
		// The labels of a namespace that exists only in the overlay.
		{"overlay-new-namespace", func() *kubetest.Cluster { return shop(fromTeamBatch()) },
			[]string{"can-reach", "deploy/job", "deploy/backend", "-n", "batch", "--to-namespace", "shop",
				"--port", "8080", "-f", "testdata/manifests/batch"}, 0},
		// A new source: before evaluates the new template on today's policies.
		{"overlay-new-source", func() *kubetest.Cluster { return shop(denyIngress()) },
			[]string{"can-reach", "deploy/newjob", "deploy/backend", "-n", "shop", "--port", "8080",
				"-f", "testdata/manifests/newjob.yaml"}, 1},
		{"overlay-no-change", func() *kubetest.Cluster { return shop(denyIngress()) },
			append(slices.Clone(frontToService), "-f", "testdata/manifests/same-default-deny.yaml"), 1},
		{"overlay-repeated-flags", func() *kubetest.Cluster { return shop(denyIngress(), denyCanary()) },
			append(slices.Clone(frontToService), "-f", "testdata/manifests/same-default-deny.yaml",
				"-f", "testdata/manifests/backend-canary.yaml",
				"--without-policy", "shop/default-deny", "--without-policy", "shop/deny-canary"), 0},
		// Without a namespace, an overlay object goes to the -n namespace, here shop
		// although the context points at web, and without -n to the context namespace.
		{"overlay-namespace-flag", func() *kubetest.Cluster {
			c := shop()
			c.Namespace = "web"

			return c
		}, append(slices.Clone(frontToService), "-f", "testdata/manifests/deny-no-namespace.yaml"), 1},
		{"overlay-namespace-context", func() *kubetest.Cluster { return shop() },
			[]string{"can-reach", "deploy/frontend", "svc/backend", "--port", "80",
				"-f", "testdata/manifests/deny-no-namespace.yaml"}, 1},
		{"overlay-target-not-found", func() *kubetest.Cluster { return shop() },
			[]string{"can-reach", "deploy/nope", "svc/backend", "-n", "shop", "--port", "80",
				"-f", "testdata/manifests/same-default-deny.yaml"}, 2},
		{"overlay-bad-policy-name", func() *kubetest.Cluster { return shop() },
			append(slices.Clone(frontToService), "--without-policy", "shop/Bad_Name"), 2},
		{"overlay-policy-not-found", func() *kubetest.Cluster { return shop() },
			append(slices.Clone(frontToService), "--without-policy", "shop/nope"), 2},
		{"overlay-invalid-manifest", func() *kubetest.Cluster { return shop() },
			append(slices.Clone(frontToService), "-f", "testdata/manifests/configmap.yaml"), 2},
		{"overlay-without-policy-elsewhere", func() *kubetest.Cluster { return shop() },
			append(slices.Clone(frontToService), "--without-policy", "web/x"), 2},
		{"overlay-new-service", func() *kubetest.Cluster { return shop(denyIngress()) },
			[]string{"can-reach", "deploy/frontend", "svc/api", "-n", "shop", "--port", "80",
				"-f", "testdata/manifests/api-service.yaml"}, 1},
		{"overlay-forbidden-workload", func() *kubetest.Cluster {
			c := shop()
			c.Forbidden = []string{"deployments shop"}

			return c
		}, []string{"can-reach", "pod/frontend-1", "deploy/backend", "-n", "shop", "--port", "8080",
			"-f", "testdata/manifests/backend-canary.yaml"}, 3},
		{"overlay-bad-without-policy", func() *kubetest.Cluster { return shop() },
			append(slices.Clone(frontToService), "--without-policy", "nope"), 2},
		// ClusterNetworkPolicy tiers, one port.
		{"cnp-admin-deny", func() *kubetest.Cluster {
			return withCluster(shop(allowFrontendOn8080()), adminIngress("deny-shop", 10, "block-shop", "Deny"))
		}, frontToService, 1},
		{"cnp-admin-accept", func() *kubetest.Cluster {
			return withCluster(shop(denyIngress()), adminIngress("allow-shop", 10, "", "Accept"))
		}, frontToService, 0},
		{"cnp-admin-pass", func() *kubetest.Cluster {
			return withCluster(shop(allowFrontendOn8080()), adminIngress("hand-over", 10, "to-namespaces", "Pass"),
				adminIngress("deny-shop", 20, "block-shop", "Deny"))
		}, frontToService, 0},
		{"cnp-same-priority", func() *kubetest.Cluster {
			return withCluster(
				shop(),
				adminIngress("a-allow", 10, "", "Accept"),
				adminIngress("b-deny", 10, "", "Deny"),
			)
		}, frontToService, 3},
		{"cnp-baseline-deny", func() *kubetest.Cluster {
			p := adminIngress("baseline-deny", 10, "", "Deny")
			p.Spec.Tier = npav1beta1.BaselineTier

			return withCluster(shop(), p)
		}, frontToService, 1},
		{"cnp-baseline-not-consulted", func() *kubetest.Cluster {
			p := adminIngress("baseline-deny", 10, "", "Deny")
			p.Spec.Tier = npav1beta1.BaselineTier

			return withCluster(shop(allowFrontendOn8080()), p)
		}, frontToService, 0},
		{"cnp-unknown-tier", func() *kubetest.Cluster {
			p := adminIngress("future", 10, "", "Deny")
			p.Spec.Tier = "Emergency"

			return withCluster(shop(), p)
		}, frontToService, 3},
		{"cnp-egress-admin-deny", func() *kubetest.Cluster {
			return withCluster(shop(), adminEgress("no-backend", 10, "to-backend", "Deny", nil))
		}, frontToService, 1},
		{"cnp-baseline-accept", func() *kubetest.Cluster {
			p := adminIngress("baseline-accept", 10, "", "Accept")
			p.Spec.Tier = npav1beta1.BaselineTier

			return withCluster(shop(), p)
		}, frontToService, 0},
		{"cnp-experimental-field", func() *kubetest.Cluster {
			return withCluster(shop(), adminEgress("nodes", 10, "", "Deny", &metav1.LabelSelector{}))
		}, frontToService, 3},
		{"cnp-port-set", func() *kubetest.Cluster {
			return withCluster(shop(allowFrontendOn8080()), adminIngress("deny-shop", 10, "", "Deny"))
		}, toBackendPorts, 1},
		{"cnp-port-set-two-layers", func() *kubetest.Cluster {
			p := adminIngress("no-http", 10, "", "Deny")
			p.Spec.Ingress[0].Protocols = tcpOnly(8080, 8080)

			return withCluster(shop(allowFrontendOn8080()), p)
		}, toBackendPorts, 1},
		{"cnp-port-set-baseline", func() *kubetest.Cluster {
			p := adminIngress("low-closed", 10, "", "Deny")
			p.Spec.Tier = npav1beta1.BaselineTier
			p.Spec.Ingress[0].Protocols = tcpOnly(1, 1024)

			return withCluster(shop(), p)
		}, toBackendPorts, 0},
		{"cnp-baseline-pass", func() *kubetest.Cluster {
			p := adminIngress("hand-over", 10, "to-default", "Pass")
			p.Spec.Tier = npav1beta1.BaselineTier

			return withCluster(shop(), p)
		}, frontToService, 0},
		{"cnp-port-set-three-tiers", func() *kubetest.Cluster {
			ssh := intstr.FromInt32(22)
			allow := allowFrontendOn8080()
			allow.Spec.Ingress[0].Ports = append(
				allow.Spec.Ingress[0].Ports,
				networkingv1.NetworkPolicyPort{Port: &ssh},
			)
			noSSH := adminIngress("no-ssh", 10, "", "Deny")
			noSSH.Spec.Ingress[0].Protocols = tcpOnly(22, 22)
			closed := adminIngress("closed", 10, "", "Deny")
			closed.Spec.Tier = npav1beta1.BaselineTier

			return withCluster(shop(allow), noSSH, closed)
		}, toBackendPorts, 0},
		{"cnp-overlay-added", func() *kubetest.Cluster { return withCluster(shop(allowFrontendOn8080())) },
			append(slices.Clone(frontToService), "-f", "testdata/manifests/admin-deny.yaml"), 1},
		{"cnp-legacy-baseline", func() *kubetest.Cluster {
			c := shop(allowFrontendOn8080())
			c.Objects["baselineadminnetworkpolicies.v1alpha1.policy.networking.k8s.io"] = map[string][]any{
				"": {json.RawMessage(`{"metadata": {"name": "default"}}`)},
			}

			return c
		}, frontToService, 3},
		{"cnp-admin-deny-baseline-selecting", func() *kubetest.Cluster {
			p := adminIngress("baseline-accept", 10, "", "Accept")
			p.Spec.Tier = npav1beta1.BaselineTier

			return withCluster(shop(allowFrontendOn8080()), adminIngress("deny-shop", 10, "", "Deny"), p)
		}, frontToService, 1},
		{"cnp-what-if", func() *kubetest.Cluster {
			return withCluster(shop(allowFrontendOn8080()), adminIngress("deny-shop", 10, "", "Deny"))
		}, append(slices.Clone(frontToService), "--without-policy", "shop/allow-frontend"), 1},
		{"cnp-without-cluster-policy", func() *kubetest.Cluster {
			return withCluster(shop(allowFrontendOn8080()), adminIngress("deny-shop", 10, "block-shop", "Deny"))
		}, append(slices.Clone(frontToService), "--without-cluster-policy", "deny-shop"), 0},
		{"cnp-without-cluster-policy-repeated", func() *kubetest.Cluster {
			return withCluster(shop(denyIngress()),
				adminIngress("deny-shop", 10, "block-shop", "Deny"),
				adminIngress("deny-shop-too", 20, "", "Deny"))
		}, append(slices.Clone(frontToService), "--without-cluster-policy", "deny-shop",
			"--without-cluster-policy", "deny-shop-too", "--without-policy", "shop/default-deny"), 0},
		{"cnp-without-cluster-policy-not-found", func() *kubetest.Cluster {
			return withCluster(shop())
		}, append(slices.Clone(frontToService), "--without-cluster-policy", "nope"), 2},
		{"cnp-without-cluster-policy-forbidden", func() *kubetest.Cluster {
			c := withCluster(shop(allowFrontendOn8080()))
			c.Forbidden = []string{cnpResource + " "}

			return c
		}, append(slices.Clone(frontToService), "--without-cluster-policy", "deny-shop"), 3},
		{"cnp-bad-without-cluster-policy", func() *kubetest.Cluster { return shop() },
			append(slices.Clone(frontToService), "--without-cluster-policy", "shop/deny-shop"), 2},
		{"cnp-fail-closed", func() *kubetest.Cluster {
			p := adminIngress("newer-peer", 10, "", "Deny")
			p.Spec.Ingress[0].From = []npav1beta1.ClusterNetworkPolicyIngressPeer{{}}

			return withCluster(shop(), p)
		}, frontToService, 1},
		{"cnp-forbidden", func() *kubetest.Cluster {
			c := withCluster(shop(allowFrontendOn8080()))
			c.Forbidden = []string{cnpResource + " "}

			return c
		}, frontToService, 3},
		{"cnp-legacy", func() *kubetest.Cluster {
			c := shop(allowFrontendOn8080())
			c.Objects["adminnetworkpolicies.v1alpha1.policy.networking.k8s.io"] = map[string][]any{
				"": {json.RawMessage(`{"metadata": {"name": "old-guard"}}`)},
			}

			return c
		}, frontToService, 3},
		// One port.
		{"open-cluster", func() *kubetest.Cluster { return shop() }, frontToService, 0},
		{"allowed-by-ingress-rule", func() *kubetest.Cluster { return shop(allowFrontendOn8080()) }, frontToService, 0},
		{"blocked-port", func() *kubetest.Cluster { return shop(allowFrontendOn8080()) },
			[]string{"can-reach", "deploy/frontend", "deploy/backend", "--port", "9090/TCP"}, 1},
		{"blocked-by-egress", func() *kubetest.Cluster { return shop(dnsOnlyEgress()) }, frontToService, 1},
		{
			"cross-namespace",
			crossNamespace,
			[]string{
				"can-reach",
				"pod/web-1",
				"svc/backend",
				"-n",
				"web",
				"--to-namespace",
				"shop",
				"--port",
				"80",
			},
			0,
		},
		{"partial", partial, frontToService, 1},
		{"undetermined", func() *kubetest.Cluster {
			c := shop()
			c.Forbidden = []string{"networkpolicies shop"}

			return c
		}, frontToService, 3},
		{"external-destination", func() *kubetest.Cluster { return shop() },
			[]string{"can-reach", "deploy/frontend", "ip/203.0.113.7", "--port", "443"}, 0},
		// Errors.
		{"service-as-source", func() *kubetest.Cluster { return shop() },
			[]string{"can-reach", "svc/backend", "deploy/frontend", "--port", "80"}, 2},
		{"two-external", func() *kubetest.Cluster { return shop() },
			[]string{"can-reach", "ip/192.0.2.1", "ip/192.0.2.2", "--port", "80"}, 2},
		{"bad-port", func() *kubetest.Cluster { return shop() },
			[]string{"can-reach", "deploy/frontend", "svc/backend", "--port", "http"}, 2},
		{"empty-port", func() *kubetest.Cluster { return shop() },
			[]string{"can-reach", "deploy/frontend", "deploy/backend", "--port="}, 2},
		{"ports-undetermined", func() *kubetest.Cluster {
			c := shop()
			c.Forbidden = []string{"networkpolicies shop"}

			return c
		}, toBackendPorts, 3},
		{"service-without-port", func() *kubetest.Cluster { return shop() },
			[]string{"can-reach", "deploy/frontend", "svc/backend"}, 2},
		{"unsupported-kind", func() *kubetest.Cluster { return shop() },
			[]string{"can-reach", "configmap/settings", "svc/backend", "--port", "80"}, 2},
		{"target-not-found", func() *kubetest.Cluster { return shop() },
			[]string{"can-reach", "deploy/nope", "svc/backend", "--port", "80"}, 2},
		{"kubectl-failed", func() *kubetest.Cluster {
			c := shop()
			c.Fail = "The connection to the server localhost:8080 was refused - did you specify the right host or port?"

			return c
		}, frontToService, 2},
		{"one-target", func() *kubetest.Cluster { return shop() }, []string{"can-reach", "deploy/frontend"}, 2},
		{"forbidden-target", func() *kubetest.Cluster {
			c := shop()
			c.Forbidden = []string{"deployments shop"}

			return c
		}, frontToService, 2},
		{"missing-destination", func() *kubetest.Cluster { return shop() },
			[]string{"can-reach", "deploy/frontend", "svc/nope", "--port", "80"}, 2},
		// Rendering of the less common parts of a verdict.
		{"unsupported-field", unsupportedField, frontToService, 3},
		{"excluded-and-warnings", excludedAndWarnings, frontToService, 0},
		{"allowed-by-egress-rule", func() *kubetest.Cluster { return shop(egressToBackend()) }, frontToService, 0},
		{"self-traffic", func() *kubetest.Cluster { return shop(denyAll()) },
			[]string{"can-reach", "pod/backend-1", "pod/backend-1", "--port", "8080"}, 0},
		{"not-deployed", notDeployed, []string{"can-reach", "deploy/frontend", "deploy/worker", "--port", "80"}, 0},
	}
}

func denyAll() networkingv1.NetworkPolicy {
	p := policy("deny-all", nil)
	p.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}

	return p
}

func egressToBackend() networkingv1.NetworkPolicy {
	p := policy("frontend-to-backend", map[string]string{"app": "frontend"})
	p.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}
	p.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{
		{
			To: []networkingv1.NetworkPolicyPeer{
				{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "backend"}}},
			},
		},
	}

	return p
}

func unsupportedField() *kubetest.Cluster {
	c := shop()
	c.Objects["networkpolicies"]["shop"] = []any{json.RawMessage(`{
		"metadata": {"namespace": "shop", "name": "future"},
		"spec": {"podSelector": {"matchLabels": {"app": "backend"}}, "policyTypes": ["Ingress"],
			"ingress": [{"from": [{"newPeer": {}}]}]}
	}`)}

	return c
}

// excludedAndWarnings adds a backend pod on the host network, which is excluded, and an ipBlock
// rule matching pod IPs, which warns.
func excludedAndWarnings() *kubetest.Cluster {
	cidr := policy("from-cidr", map[string]string{"app": "backend"})
	cidr.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}
	cidr.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{
		From: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.0/24"}}},
	}}
	c := shop(cidr)
	c.Objects["pods"]["shop"] = append(c.Objects["pods"]["shop"], corev1.Pod{
		Namespace: "shop",
		Name:      "backend-host",
		Labels:    map[string]string{"app": "backend"},
		Spec:      corev1.PodSpec{HostNetwork: true},
		Status:    corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "192.168.1.5"},
	})

	return c
}

func notDeployed() *kubetest.Cluster {
	c := shop()
	worker := map[string]string{"app": "worker"}
	c.Objects["deployments"]["shop"] = append(c.Objects["deployments"]["shop"], appsv1.Deployment{
		Namespace: "shop", Name: "worker",
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: worker},
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: worker}},
		},
	})

	return c
}

// crossNamespace has a client in namespace web and a backend that accepts only namespace web, so
// a mix-up of source and destination namespaces changes the verdict.
func crossNamespace() *kubetest.Cluster {
	fromWeb := policy("from-web", map[string]string{"app": "backend"})
	fromWeb.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}
	fromWeb.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{
		From: []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{
			MatchLabels: map[string]string{"kubernetes.io/metadata.name": "web"},
		}}},
	}}
	c := shop(fromWeb)
	c.Objects["pods"]["web"] = []any{corev1.Pod{
		Namespace: "web", Name: "web-1", Labels: map[string]string{"app": "web"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.1.1"},
	}}

	return c
}

func partial() *kubetest.Cluster {
	closed := policy("v2-closed", map[string]string{"v": "2"})
	closed.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}
	c := shop(closed)
	pods := c.Objects["pods"]["shop"]
	backend2, ok := pods[3].(corev1.Pod)
	if !ok {
		panic("fixture: pods[3] is not a Pod")
	}
	backend2.Labels = map[string]string{"app": "backend", "v": "2"}
	pods[3] = backend2

	return c
}

func (s *CommandSuite) TestGoldenOutputs() {
	var jsonOutputs []string
	for _, tc := range goldenCases() {
		for _, format := range []string{"text", "json"} {
			s.Run(tc.name+"/"+format, func() {
				args := append(slices.Clone(tc.args), "-o", format)
				first := run("kubectl-varco", tc.cluster(), args...)
				second := run("kubectl-varco", tc.cluster(), args...)

				s.Equal(tc.code, first.code, "exit code\nstdout:\n%s\nstderr:\n%s", first.stdout, first.stderr)
				s.Equal(first, second, "the same input gives the same bytes")
				s.NotContains(first.stdout+first.stderr, "\x1b", "no terminal control sequences")
				s.checkGolden(tc.name+"."+format+".golden",
					fmt.Sprintf("exit: %d\n--- stdout\n%s--- stderr\n%s", first.code, first.stdout, first.stderr))

				if format == "json" {
					s.True(json.Valid([]byte(first.stdout)), "stdout is one JSON document: %s", first.stdout)
					jsonOutputs = append(jsonOutputs, first.stdout)
				}
			})
		}
	}
	s.checkJSONKeys(jsonOutputs)
}

func (s *CommandSuite) TestEveryOutputCarriesTheEnforcementNote() {
	for _, format := range []string{"text", "json"} {
		res := run("kubectl-varco", shop(), "can-reach", "deploy/frontend", "svc/backend", "--port", "80", "-o", format)
		s.Contains(res.stdout, "enforcement depends on the cluster network plugin")
	}
}

func (s *CommandSuite) TestHelpUsesThePluginName() {
	plugin := run("kubectl-varco", shop(), "can-reach", "--help")
	s.Equal(0, plugin.code)
	s.Contains(plugin.stdout, "kubectl varco can-reach")
	s.Empty(plugin.stderr)

	direct := run("varco", shop(), "can-reach", "--help")
	s.Contains(direct.stdout, "kubectl-varco can-reach")
}

func (s *CommandSuite) TestConnectionFlagsReachKubectl() {
	c := shop()
	run("kubectl-varco", c, "can-reach", "deploy/frontend", "svc/backend", "--port", "80",
		"--context", "prod", "--as", "auditor", "--as-group", "a", "--as-group", "b", "--insecure-skip-tls-verify")

	for _, call := range c.Calls() {
		s.Equal(
			[]string{
				"--as=auditor",
				"--as-group=a",
				"--as-group=b",
				"--context=prod",
				"--insecure-skip-tls-verify=true",
			},
			call[:5],
		)
	}
}

// checkGolden compares got with testdata/name, or rewrites the file with -update.
func (s *CommandSuite) checkGolden(name, got string) {
	path := filepath.Join("testdata", name)
	if *update {
		s.Require().NoError(os.WriteFile(path, []byte(got), 0o600))

		return
	}
	want, err := os.ReadFile(path)
	s.Require().NoError(err, "missing golden file; run go test ./internal/cli -update")
	s.Equal(string(want), got)
}

// checkJSONKeys collects every key path of the JSON outputs and compares the set with
// testdata/json-format-v1.keys, so removing or renaming a key of the documented format fails.
// Adding a key means updating the file on purpose.
func (s *CommandSuite) checkJSONKeys(outputs []string) {
	paths := map[string]bool{}
	for _, out := range outputs {
		var doc any
		s.Require().NoError(json.Unmarshal([]byte(out), &doc))
		collectPaths(doc, "", paths)
	}
	got := strings.Join(slices.Sorted(maps.Keys(paths)), "\n") + "\n"
	s.checkGolden("json-format-v1.keys", got)
}

func collectPaths(v any, prefix string, paths map[string]bool) {
	switch node := v.(type) {
	case map[string]any:
		// labels are data, not format: their keys come from the cluster.
		if strings.HasSuffix(prefix, ".labels") {
			return
		}
		for k, child := range node {
			path := prefix + "." + k
			paths[path] = true
			collectPaths(child, path, paths)
		}
	case []any:
		for _, child := range node {
			collectPaths(child, prefix+"[]", paths)
		}
	}
}

func (s *CommandSuite) TestNamesThatLookLikeFlagsNeverReachKubectl() {
	for _, args := range [][]string{
		{"can-reach", "deploy/-A", "svc/backend", "--port", "80"},
		{"can-reach", "deploy/--server=https://attacker.example", "svc/backend", "--port", "80"},
		{"can-reach", "deploy/frontend", "svc/backend", "--port", "80", "-n=--server=https://attacker.example"},
		{"can-reach", "deploy/frontend", "svc/backend", "--port", "80", "--to-namespace", "-A"},
		{"can-reach", "deploy/frontend", "svc/backend", "--port", "80", "--without-policy", "-A/x"},
		{"can-reach", "deploy/frontend", "svc/backend", "--port", "80", "-n", "shop", "--without-policy", "web/x"},
		{"can-reach", "deploy/frontend", "svc/backend", "--port", "80", "--without-cluster-policy", "-A"},
		{"can-reach", "deploy/frontend", "svc/backend", "--port", "80", "--without-cluster-policy", "shop/deny-shop"},
		{"can-reach", "deploy/frontend", "svc/backend", "--port", "80", "-f", "testdata/manifests/configmap.yaml"},
	} {
		c := shop()
		res := run("kubectl-varco", c, args...)

		s.Equal(2, res.code, "%v", args)
		for _, call := range c.Calls() {
			s.NotContains(call, "get", "%v reached a kubectl read", args)
		}
	}
}

// -f manifests are decoded locally and never handed to kubectl, and
// an overlay run only reads.
func (s *CommandSuite) TestManifestsNeverReachKubectl() {
	c := shop(allowFrontendOn8080())
	res := run("kubectl-varco", c, "can-reach", "deploy/frontend", "svc/backend", "-n", "shop", "--port", "80",
		"-f", "testdata/manifests/close-allow-frontend.yaml", "--without-policy", "shop/allow-frontend")

	// The overlay replaces shop/allow-frontend and --without-policy then removes it: no policy is
	// left, so the after verdict is reachable.
	s.Equal(0, res.code, res.stderr)
	s.Require().NotEmpty(c.Calls())
	for _, call := range c.Calls() {
		s.NotContains(call, "testdata/manifests", "a manifest reached kubectl")
		s.True(
			slices.Contains(call, "get") || slices.Contains(call, "config"),
			"kubectl call that is not a read: %v",
			call,
		)
	}
}

func (s *CommandSuite) TestUnknownOutputFormatIsRejectedBeforeAnyCall() {
	c := shop()
	res := run("kubectl-varco", c, "can-reach", "deploy/frontend", "svc/backend", "--port", "80", "-o", "yaml")

	s.Equal(2, res.code)
	s.Contains(res.stderr, "unknown output format")
	s.Empty(c.Calls())
}

func (s *CommandSuite) TestFlagErrorsStillGiveTheJSONDocument() {
	res := run("kubectl-varco", shop(), "can-reach", "--bogus", "-o", "json", "deploy/frontend", "svc/backend")

	s.Equal(2, res.code)
	s.JSONEq(`{"formatVersion":1,"error":{"code":"UsageError","message":"unknown flag: --bogus"}}`, res.stdout)
}

func (s *CommandSuite) TestPorts() {
	for port, code := range map[string]int{
		"53/udp": 0, "9000/SCTP": 0, "65535": 0, "1": 0,
		"0": 2, "65536": 2, "80/ICMP": 2, "-1": 2, "80/": 2,
	} {
		res := run(
			"kubectl-varco",
			shop(),
			"can-reach",
			"deploy/frontend",
			"deploy/backend",
			"--port",
			port,
			"-o",
			"json",
		)
		s.Equal(code, res.code, "--port %s: %s", port, res.stderr)
	}
}

func (s *CommandSuite) TestPluginNameWithAFullPath() {
	res := run("/usr/local/bin/kubectl-varco", shop(), "can-reach", "--help")

	s.Contains(res.stdout, "kubectl varco can-reach")
}

func (s *CommandSuite) TestBrokenStdoutGivesNoSecondDocument() {
	var stderr bytes.Buffer
	code := cli.Run(
		"kubectl-varco",
		[]string{"can-reach", "deploy/frontend", "svc/backend", "--port", "80", "-o", "json"},
		failingWriter{},
		&stderr,
		shop().Run,
	)

	s.Equal(2, code)
	s.Contains(stderr.String(), "write output")
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }
