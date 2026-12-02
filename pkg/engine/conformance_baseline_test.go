package engine_test

import (
	corev1 "k8s.io/api/core/v1"
	npav1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"github.com/CDimonaco/varco/pkg/engine"
)

// conformanceBaselineTier ports the Baseline tier standard tests of the upstream conformance
// suite, conformance/tests/baseline-admin-network-policy-standard-*.go in
// sigs.k8s.io/network-policy-api v0.3.1 (Copyright The Kubernetes Authors, Apache License 2.0).
// Each upstream test is one entry named by its ShortName, each t.Run one step named as upstream
// names it, and each PokeServer one probe. A change in the middle of a t.Run starts a new step,
// and a t.Cleanup becomes a last step. Upstream runs the steps in order on one cluster, so a
// step's change stays for the next ones.
func conformanceBaselineTier() []conformanceTest {
	return []conformanceTest{
		{
			name:     "CNPBaselineTierEgressInlineCIDRPeers",
			fixtures: []string{"baseline_tier/standard-egress-inline-cidr-rules.yaml"},
			steps: []conformanceStep{
				{
					name: "Should support a 'deny-egress' rule policy for egress-cidr-peer",
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							true,
						},
					},
				},
				{
					name: "Should support a 'deny-egress' rule policy for egress-cidr-peer, after change 1",
					mutate: func(snap *engine.Snapshot) {
						setNamespaceLabels(
							snap,
							"network-policy-conformance-slytherin",
							map[string]string{"conformance-house": "denied-namespace-label"},
						)
					},
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							false,
						},
					},
				},
				{
					name: "Should support a 'deny-egress' rule policy for egress-cidr-peer, after change 2",
					mutate: func(snap *engine.Snapshot) {
						setNamespaceLabels(
							snap,
							"network-policy-conformance-slytherin",
							map[string]string{"conformance-house": "slytherin"},
						)
					},
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							true,
						},
					},
				},
				{
					name: "Should support an 'allow-egress' rule policy for egress-cidr-peer",
					mutate: func(snap *engine.Snapshot) {
						mutateCNP(snap, "default", func(mutate *npav1beta1.ClusterNetworkPolicy) {
							newRule := []npav1beta1.ClusterNetworkPolicyEgressRule{
								{
									Name:   "allow-egress-to-specific-podIPs",
									Action: "Accept",
									To: []npav1beta1.ClusterNetworkPolicyEgressPeer{
										{
											Networks: []npav1beta1.CIDR{
												npav1beta1.CIDR(
													conformancePodIP(
														snap,
														"network-policy-conformance-ravenclaw/luna-lovegood-0",
													) + "/32",
												),
												npav1beta1.CIDR(
													conformancePodIP(
														snap,
														"network-policy-conformance-hufflepuff/cedric-diggory-0",
													) + "/32",
												),
											},
										},
									},
								},
							}
							mutate.Spec.Egress = append(newRule, mutate.Spec.Egress...)
						})
					},
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							false,
						},
					},
				},
			},
		},
		{
			name:     "CNPBaselineTierEgressSCTP",
			fixtures: []string{"baseline_tier/standard-egress-sctp-rules.yaml"},
			steps: []conformanceStep{
				{
					name: "Should support an 'allow-egress' policy for SCTP protocol; ensure rule ordering is respected",
					probes: []probe{
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							true,
						},
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 9005, Protocol: corev1.ProtocolSCTP},
							true,
						},
					},
				},
				{
					name: "Should support an 'allow-egress' policy for SCTP protocol at the specified port",
					probes: []probe{
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							true,
						},
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 9005, Protocol: corev1.ProtocolSCTP},
							false,
						},
					},
				},
				{
					name: "Should support an 'deny-egress' policy for SCTP protocol; ensure rule ordering is respected",
					mutate: func(snap *engine.Snapshot) {
						mutateCNP(snap, "default", func(mutate *npav1beta1.ClusterNetworkPolicy) {
							mutate.Spec.Egress[0], mutate.Spec.Egress[1] = mutate.Spec.Egress[1], mutate.Spec.Egress[0]
						})
					},
					probes: []probe{
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							false,
						},
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 9005, Protocol: corev1.ProtocolSCTP},
							false,
						},
					},
				},
				{
					name: "Should support a 'deny-egress' policy for SCTP protocol at the specified port",
					probes: []probe{
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							false,
						},
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 9005, Protocol: corev1.ProtocolSCTP},
							true,
						},
					},
				},
			},
		},
		{
			name:     "CNPBaselineTierEgressTCP",
			fixtures: []string{"baseline_tier/standard-egress-tcp-rules.yaml"},
			steps: []conformanceStep{
				{
					name: "Should support an 'allow-egress' policy for TCP protocol; ensure rule ordering is respected",
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							true,
						},
					},
				},
				{
					name: "Should support an 'allow-egress' policy for TCP protocol at the specified port",
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
					},
				},
				{
					name: "Should not affect ingress traffic when only egress rules are specified",
					probes: []probe{
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-slytherin/draco-malfoy-0",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
					},
				},
				{
					name: "Should support an 'deny-egress' policy for TCP protocol; ensure rule ordering is respected",
					mutate: func(snap *engine.Snapshot) {
						mutateCNP(snap, "default", func(mutate *npav1beta1.ClusterNetworkPolicy) {
							mutate.Spec.Egress[0], mutate.Spec.Egress[1] = mutate.Spec.Egress[1], mutate.Spec.Egress[0]
						})
					},
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							false,
						},
					},
				},
				{
					name: "Should support a 'deny-egress' policy for TCP protocol at the specified port",
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							true,
						},
					},
				},
			},
		},
		{
			name:     "CNPBaselineTierEgressUDP",
			fixtures: []string{"baseline_tier/standard-egress-udp-rules.yaml"},
			steps: []conformanceStep{
				{
					name: "Should support an 'allow-egress' policy for UDP protocol; ensure rule ordering is respected",
					probes: []probe{
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							true,
						},
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 5353, Protocol: corev1.ProtocolUDP},
							true,
						},
					},
				},
				{
					name: "Should support an 'allow-egress' policy for UDP protocol at the specified port",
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
				{
					name: "Should support an 'deny-egress' policy for UDP protocol; ensure rule ordering is respected",
					mutate: func(snap *engine.Snapshot) {
						mutateCNP(snap, "default", func(mutate *npav1beta1.ClusterNetworkPolicy) {
							mutate.Spec.Egress[0], mutate.Spec.Egress[1] = mutate.Spec.Egress[1], mutate.Spec.Egress[0]
						})
					},
					probes: []probe{
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							false,
						},
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							engine.Port{Number: 5353, Protocol: corev1.ProtocolUDP},
							false,
						},
					},
				},
				{
					name: "Should support a 'deny-egress' policy for UDP protocol at the specified port",
					probes: []probe{
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 5353, Protocol: corev1.ProtocolUDP},
							false,
						},
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							true,
						},
					},
				},
			},
		},
		{
			name:     "CNPBaselineTierGress",
			fixtures: []string{"baseline_tier/standard-gress-rules-combined.yaml"},
			steps: []conformanceStep{
				{
					name: "Should support an 'allow-gress' policy across different protocols",
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							true,
						},
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							true,
						},
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							true,
						},
					},
				},
				{
					name: "Should support an 'allow-gress' policy across different protocols at the specified ports",
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 5353, Protocol: corev1.ProtocolUDP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 9005, Protocol: corev1.ProtocolSCTP},
							false,
						},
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
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 5353, Protocol: corev1.ProtocolUDP},
							true,
						},
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							false,
						},
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							true,
						},
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 9005, Protocol: corev1.ProtocolSCTP},
							false,
						},
					},
				},
				{
					name: "Should support an 'deny-gress' policy across different protocols",
					mutate: func(snap *engine.Snapshot) {
						mutateCNP(snap, "default", func(mutate *npav1beta1.ClusterNetworkPolicy) {
							mutate.Spec.Egress[0], mutate.Spec.Egress[1] = mutate.Spec.Egress[1], mutate.Spec.Egress[0]
							mutate.Spec.Ingress[0], mutate.Spec.Ingress[1] = mutate.Spec.Ingress[1], mutate.Spec.Ingress[0]
						})
					},
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							false,
						},
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							false,
						},
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							false,
						},
					},
				},
				{
					name: "Should support a 'deny-gress' policy across different protocols at the specified ports",
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 5353, Protocol: corev1.ProtocolUDP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 9005, Protocol: corev1.ProtocolSCTP},
							true,
						},
						{
							"network-policy-conformance-slytherin/draco-malfoy-0",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-slytherin/draco-malfoy-1",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-slytherin/draco-malfoy-0",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							false,
						},
						{
							"network-policy-conformance-slytherin/draco-malfoy-1",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 5353, Protocol: corev1.ProtocolUDP},
							true,
						},
						{
							"network-policy-conformance-slytherin/draco-malfoy-0",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							false,
						},
						{
							"network-policy-conformance-slytherin/draco-malfoy-1",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 9005, Protocol: corev1.ProtocolSCTP},
							true,
						},
					},
				},
			},
		},
		{
			name:     "CNPBaselineTierIngressSCTP",
			fixtures: []string{"baseline_tier/standard-ingress-sctp-rules.yaml"},
			steps: []conformanceStep{
				{
					name: "Should support an 'allow-ingress' policy for SCTP protocol; ensure rule ordering is respected",
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 9005, Protocol: corev1.ProtocolSCTP},
							true,
						},
					},
				},
				{
					name: "Should support an 'allow-ingress' policy for SCTP protocol at the specified port",
					probes: []probe{
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							true,
						},
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							engine.Port{Number: 9005, Protocol: corev1.ProtocolSCTP},
							false,
						},
					},
				},
				{
					name: "Should support an 'deny-ingress' policy for SCTP protocol; ensure rule ordering is respected",
					mutate: func(snap *engine.Snapshot) {
						mutateCNP(snap, "default", func(mutate *npav1beta1.ClusterNetworkPolicy) {
							mutate.Spec.Ingress[0], mutate.Spec.Ingress[1] = mutate.Spec.Ingress[1], mutate.Spec.Ingress[0]
						})
					},
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							engine.Port{Number: 9005, Protocol: corev1.ProtocolSCTP},
							false,
						},
					},
				},
				{
					name: "Should support a 'deny-ingress' policy for SCTP protocol at the specified port",
					probes: []probe{
						{
							"network-policy-conformance-slytherin/draco-malfoy-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							false,
						},
						{
							"network-policy-conformance-slytherin/draco-malfoy-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 9005, Protocol: corev1.ProtocolSCTP},
							true,
						},
					},
				},
			},
		},
		{
			name:     "CNPBaselineTierIngressTCP",
			fixtures: []string{"baseline_tier/standard-ingress-tcp-rules.yaml"},
			steps: []conformanceStep{
				{
					name: "Should support an 'allow-ingress' policy for TCP protocol; ensure rule ordering is respected",
					probes: []probe{
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							true,
						},
					},
				},
				{
					name: "Should support an 'allow-ingress' policy for TCP protocol at the specified port",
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
				{
					name: "Should not affect egress traffic when only ingress rules are specified",
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
					},
				},
				{
					name: "Should support an 'deny-ingress' policy for TCP protocol; ensure rule ordering is respected",
					mutate: func(snap *engine.Snapshot) {
						mutateCNP(snap, "default", func(mutate *npav1beta1.ClusterNetworkPolicy) {
							mutate.Spec.Ingress[0], mutate.Spec.Ingress[1] = mutate.Spec.Ingress[1], mutate.Spec.Ingress[0]
						})
					},
					probes: []probe{
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							false,
						},
					},
				},
				{
					name: "Should support a 'deny-ingress' policy for TCP protocol at the specified port",
					probes: []probe{
						{
							"network-policy-conformance-slytherin/draco-malfoy-0",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-slytherin/draco-malfoy-1",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							true,
						},
					},
				},
			},
		},
		{
			name:     "CNPBaselineTierIngressUDP",
			fixtures: []string{"baseline_tier/standard-ingress-udp-rules.yaml"},
			steps: []conformanceStep{
				{
					name: "Should support an 'allow-ingress' policy for UDP protocol; ensure rule ordering is respected",
					probes: []probe{
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							true,
						},
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							engine.Port{Number: 5353, Protocol: corev1.ProtocolUDP},
							true,
						},
					},
				},
				{
					name: "Should support an 'allow-ingress' policy for UDP protocol at the specified port",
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
				{
					name: "Should support an 'deny-ingress' policy for UDP protocol; ensure rule ordering is respected",
					mutate: func(snap *engine.Snapshot) {
						mutateCNP(snap, "default", func(mutate *npav1beta1.ClusterNetworkPolicy) {
							mutate.Spec.Ingress[0], mutate.Spec.Ingress[1] = mutate.Spec.Ingress[1], mutate.Spec.Ingress[0]
						})
					},
					probes: []probe{
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							false,
						},
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 5353, Protocol: corev1.ProtocolUDP},
							false,
						},
					},
				},
				{
					name: "Should support a 'deny-ingress' policy for UDP protocol at the specified port",
					probes: []probe{
						{
							"network-policy-conformance-slytherin/draco-malfoy-0",
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							engine.Port{Number: 5353, Protocol: corev1.ProtocolUDP},
							false,
						},
						{
							"network-policy-conformance-slytherin/draco-malfoy-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							true,
						},
					},
				},
			},
		},
		{
			name:     "CNPBaselineTierPodSelector",
			fixtures: []string{"baseline_tier/standard-pod-selector-rules.yaml"},
			steps: []conformanceStep{
				{
					name: "Should support pod selectors in egress peers",
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
					},
				},
				{
					name: "Should support pod selectors in ingress peers",
					probes: []probe{
						{
							"network-policy-conformance-slytherin/draco-malfoy-1",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-slytherin/draco-malfoy-0",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
					},
				},
				{
					name: "Should support pod selectors in ingress peers, after change 1",
					mutate: func(snap *engine.Snapshot) {
						setRoleLabel(snap, "network-policy-conformance-hufflepuff/cedric-diggory-0", "blocked")
					},
					probes: []probe{
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
					},
				},
				{
					name: "Should support pod selectors in ingress peers, after change 2",
					mutate: func(snap *engine.Snapshot) {
						setRoleLabel(snap, "network-policy-conformance-hufflepuff/cedric-diggory-0", "")
					},
					probes: []probe{
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
					},
				},
				{
					name: "Should support pod selectors in ingress peers, after change 3",
					mutate: func(snap *engine.Snapshot) {
						setRoleLabel(snap, "network-policy-conformance-hufflepuff/cedric-diggory-1", "blocked")
					},
					probes: []probe{
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
					},
				},
				{
					name: "Should support pod selectors in ingress peers, labels removed",
					mutate: func(snap *engine.Snapshot) {
						setRoleLabel(snap, "network-policy-conformance-hufflepuff/cedric-diggory-0", "")
						setRoleLabel(snap, "network-policy-conformance-hufflepuff/cedric-diggory-1", "")
					},
				},
				{
					name: "Should support pod selectors in the subject",
					probes: []probe{
						{
							"network-policy-conformance-slytherin/draco-malfoy-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
					},
				},
				{
					name: "Should support pod selectors in the subject, after change 1",
					mutate: func(snap *engine.Snapshot) {
						setRoleLabel(snap, "network-policy-conformance-ravenclaw/luna-lovegood-0", "restricted")
					},
					probes: []probe{
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
					},
				},
				{
					name: "Should support pod selectors in the subject, after change 2",
					mutate: func(snap *engine.Snapshot) {
						setRoleLabel(snap, "network-policy-conformance-ravenclaw/luna-lovegood-0", "")
					},
					probes: []probe{
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
					},
				},
				{
					name: "Should support pod selectors in the subject, after change 3",
					mutate: func(snap *engine.Snapshot) {
						setRoleLabel(snap, "network-policy-conformance-ravenclaw/luna-lovegood-1", "restricted")
					},
					probes: []probe{
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
					},
				},
				{
					name: "Should support pod selectors in the subject, labels removed",
					mutate: func(snap *engine.Snapshot) {
						setRoleLabel(snap, "network-policy-conformance-ravenclaw/luna-lovegood-0", "")
						setRoleLabel(snap, "network-policy-conformance-ravenclaw/luna-lovegood-1", "")
					},
				},
			},
		},
		{
			name:     "CNPBaselineTierPortRange",
			fixtures: []string{"baseline_tier/standard-port-range-rules-combined.yaml"},
			steps: []conformanceStep{
				{
					name: "Should support egress port range rules across different protocols",
					probes: []probe{
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							engine.Port{Number: 5353, Protocol: corev1.ProtocolUDP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 9005, Protocol: corev1.ProtocolSCTP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-slytherin/draco-malfoy-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
					},
				},
				{
					name: "Should support ingress port range rules across different protocols",
					probes: []probe{
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							false,
						},
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 53, Protocol: corev1.ProtocolUDP},
							true,
						},
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 5353, Protocol: corev1.ProtocolUDP},
							true,
						},
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-slytherin/draco-malfoy-0",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
							true,
						},
						{
							"network-policy-conformance-slytherin/draco-malfoy-0",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 9005, Protocol: corev1.ProtocolSCTP},
							true,
						},
						{
							"network-policy-conformance-slytherin/draco-malfoy-1",
							"network-policy-conformance-gryffindor/harry-potter-0",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
					},
				},
			},
		},
		{
			name:     "CNPBaselineTierSamePriority",
			fixtures: []string{"baseline_tier/standard-same-priority.yaml"},
			steps: []conformanceStep{
				{
					name: "Should deny traffic in both directions for each same-priority policy",
					probes: []probe{
						{
							"network-policy-conformance-slytherin/draco-malfoy-0",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-slytherin/draco-malfoy-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-slytherin/draco-malfoy-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							false,
						},
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							"network-policy-conformance-slytherin/draco-malfoy-1",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							false,
						},
					},
				},
				{
					name: "Should not apply one same-priority policy's rules to another policy's subject",
					probes: []probe{
						{
							"network-policy-conformance-slytherin/draco-malfoy-0",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-slytherin/draco-malfoy-1",
							engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-slytherin/draco-malfoy-1",
							"network-policy-conformance-hufflepuff/cedric-diggory-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-hufflepuff/cedric-diggory-0",
							"network-policy-conformance-slytherin/draco-malfoy-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
					},
				},
				{
					name: "Should not affect traffic matching no same-priority policy",
					probes: []probe{
						{
							"network-policy-conformance-ravenclaw/luna-lovegood-0",
							"network-policy-conformance-gryffindor/harry-potter-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
						{
							"network-policy-conformance-gryffindor/harry-potter-0",
							"network-policy-conformance-ravenclaw/luna-lovegood-1",
							engine.Port{Number: 80, Protocol: corev1.ProtocolTCP},
							true,
						},
					},
				},
			},
		},
	}
}
