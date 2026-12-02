package engine_test

import (
	corev1 "k8s.io/api/core/v1"
	npav1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"github.com/CDimonaco/varco/pkg/engine"
)

// conformanceExperimental ports the experimental tests of both tiers of the upstream conformance
// suite, conformance/tests/*-network-policy-experimental-*.go in sigs.k8s.io/network-policy-api
// v0.3.1 (Copyright The Kubernetes Authors, Apache License 2.0), in the same way as
// conformanceBaselineTier. The node peer tests are in TestExperimentalNodePeers: varco does not
// evaluate nodes peers, and their server pods use the host network.
func conformanceExperimental() []conformanceTest {
	return []conformanceTest{
		{
			name:     "CNPAdminTierEgressNamedPort",
			fixtures: []string{"admin_tier/standard-egress-tcp-rules.yaml"},
			steps: []conformanceStep{
				{
					name: "Should support an 'allow-egress' policy for named port",
					mutate: func(snap *engine.Snapshot) {
						mutateCNP(snap, "egress-tcp", func(mutate *npav1beta1.ClusterNetworkPolicy) {
							namedPortRule := mutate.Spec.Egress[5]
							webPort := "web"
							namedPortRule.Protocols = []npav1beta1.ClusterNetworkPolicyProtocol{
								{
									DestinationNamedPort: webPort,
								},
							}
							mutate.Spec.Egress[5] = namedPortRule
						})
					},
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							false,
						},
					},
				},
			},
		},
		{
			name:     "CNPAdminTierIngressNamedPort",
			fixtures: []string{"admin_tier/standard-ingress-udp-rules.yaml"},
			steps: []conformanceStep{
				{
					name: "Should support an 'allow-ingress' policy for named port",
					mutate: func(snap *engine.Snapshot) {
						mutateCNP(snap, "ingress-udp", func(mutate *npav1beta1.ClusterNetworkPolicy) {
							dnsPortRule := mutate.DeepCopy().Spec.Ingress[5]
							dnsPort := "dns"
							dnsPortRule.Protocols = []npav1beta1.ClusterNetworkPolicyProtocol{
								{
									DestinationNamedPort: dnsPort,
								},
							}
							mutate.Spec.Ingress[5] = dnsPortRule
						})
					},
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 5353, Protocol: corev1.ProtocolUDP},
							false,
						},
					},
				},
			},
		},
		{
			name:     "CNPBaselineTierEgressNamedPort",
			fixtures: []string{"baseline_tier/standard-egress-udp-rules.yaml"},
			steps: []conformanceStep{
				{
					name: "Should support an 'allow-egress' policy for named port",
					mutate: func(snap *engine.Snapshot) {
						mutateCNP(snap, "default", func(mutate *npav1beta1.ClusterNetworkPolicy) {
							dnsPortRule := mutate.Spec.Egress[3]
							dnsPort := "dns"
							dnsPortRule.Protocols = []npav1beta1.ClusterNetworkPolicyProtocol{
								{
									DestinationNamedPort: dnsPort,
								},
							}
							mutate.Spec.Egress[3] = dnsPortRule
						})
					},
					probes: []probe{
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							true,
						},
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 5353, Protocol: corev1.ProtocolUDP},
							false,
						},
					},
				},
			},
		},
		{
			name:     "CNPBaselineTierIngressNamedPort",
			fixtures: []string{"baseline_tier/standard-ingress-tcp-rules.yaml"},
			steps: []conformanceStep{
				{
					name: "Should support an 'allow-ingress' policy for named port",
					mutate: func(snap *engine.Snapshot) {
						mutateCNP(snap, "default", func(mutate *npav1beta1.ClusterNetworkPolicy) {
							namedPortRule := mutate.Spec.Ingress[3]
							webPort := "web"
							namedPortRule.Protocols = []npav1beta1.ClusterNetworkPolicyProtocol{
								{
									DestinationNamedPort: webPort,
								},
							}
							mutate.Spec.Ingress[3] = namedPortRule
						})
					},
					probes: []probe{
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							false,
						},
					},
				},
			},
		},
	}
}
