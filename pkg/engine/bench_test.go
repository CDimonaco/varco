package engine_test

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/CDimonaco/varco/pkg/engine"
)

// largeSnapshot builds a cluster of 1,000 pods and 300 policies in the two namespaces of the
// question, with policies that use pod and namespace selectors, ipBlocks, numbered
// and named ports. With unique, every pod carries a label of its own, so no two pods share a group:
// the worst case, 500 x 500 pairs. Otherwise each namespace has a Deployment of 400 pods whose
// labels form 10 groups and a StatefulSet of 100 pods, each with its own pod-name label, as
// StatefulSet pods have.
func largeSnapshot(unique bool) engine.Snapshot {
	const podsPerSide, statefulPods, policiesPerSide = 500, 100, 150

	snap := engine.Snapshot{Context: engine.Context{Name: "bench", Cluster: "bench"}}
	for side, ns := range []string{"front", "back"} {
		snap.Namespaces = append(snap.Namespaces, namespace(ns, map[string]string{"team": ns}))
		for _, kind := range []engine.TargetKind{engine.KindDeployment, engine.KindStatefulSet} {
			snap.Workloads = append(snap.Workloads, engine.Workload{
				Kind: kind, Namespace: ns, Name: string(kind),
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"tier": ns, "kind": string(kind)}},
			})
		}
		for i := range podsPerSide {
			labels := map[string]string{
				"tier":  ns,
				"kind":  string(engine.KindDeployment),
				"shard": strconv.Itoa(i % 10),
			}
			if unique || i < statefulPods {
				labels["kind"] = string(engine.KindStatefulSet)
				labels["pod-name"] = fmt.Sprintf("%s-%d", ns, i)
			}
			ip := fmt.Sprintf("10.%d.%d.%d", side, i/250, i%250+1)
			pod := runningPod(
				ns,
				fmt.Sprintf("%s-%d", ns, i),
				ip,
				labels,
				containerPort("http", 8080, corev1.ProtocolTCP),
			)
			snap.Pods = append(snap.Pods, pod)
		}
		for i := range policiesPerSide {
			p := netpol(ns, fmt.Sprintf("p-%d", i), map[string]string{"shard": strconv.Itoa(i % 10)})
			p = withIngress(p, networkingv1.NetworkPolicyIngressRule{
				From: []networkingv1.NetworkPolicyPeer{
					nsPeer(map[string]string{"team": "front"}),
					ipPeer("10.9.0.0/16"),
				},
				Ports: []networkingv1.NetworkPolicyPort{intPort(int32(8000 + i)), namedPort("http")},
			})
			p = withEgress(p, toPeers(podPeer(map[string]string{"shard": strconv.Itoa(i % 7)})))
			snap.Policies = append(snap.Policies, p)
		}
	}

	return snap
}

// largeQueries asks from front to back, between the workloads of one kind, with and without a
// port.
func largeQueries(kind engine.TargetKind) map[string]engine.Query {
	src := engine.Target{Kind: kind, Namespace: "front", Name: string(kind)}
	dst := engine.Target{Kind: kind, Namespace: "back", Name: string(kind)}

	return map[string]engine.Query{
		"port":    {Source: src, Destination: dst, Port: tcp(8080)},
		"no port": {Source: src, Destination: dst},
	}
}

// TestLargeClusterWithinBudget is the time budget: on 1,000 pods and 300 policies an answer arrives
// within 5 seconds once the cluster state is read. The worst case, where no two pods share a
// group, is measured by BenchmarkEvaluateLargeCluster instead: its time depends on the CPUs of
// the machine more than on the engine.
func TestLargeClusterWithinBudget(t *testing.T) {
	t.Parallel()
	snap := largeSnapshot(false)

	for _, kind := range []engine.TargetKind{engine.KindDeployment, engine.KindStatefulSet} {
		for name, q := range largeQueries(kind) {
			start := time.Now()
			verdict, err := engine.Evaluate(snap, q)
			elapsed := time.Since(start)

			if err != nil {
				t.Fatalf("%s %s: %v", kind, name, err)
			}
			if len(verdict.Pairs) == 0 {
				t.Fatalf("%s %s: no pair evaluated", kind, name)
			}
			if elapsed > 5*time.Second {
				t.Errorf("%s %s: %s for %d pairs, the budget is 5s", kind, name, elapsed, len(verdict.Pairs))
			}
			t.Logf("%s %s: %d pairs in %s", kind, name, len(verdict.Pairs), elapsed)
		}
	}
}

// BenchmarkEvaluateLargeCluster measures the cluster of TestLargeClusterWithinBudget and the worst
// case, 500 x 500 pairs.
func BenchmarkEvaluateLargeCluster(b *testing.B) {
	for _, unique := range []bool{false, true} {
		snap := largeSnapshot(unique)
		for name, q := range largeQueries(engine.KindStatefulSet) {
			b.Run(fmt.Sprintf("unique=%t/%s", unique, name), func(b *testing.B) {
				for b.Loop() {
					if _, err := engine.Evaluate(snap, q); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
