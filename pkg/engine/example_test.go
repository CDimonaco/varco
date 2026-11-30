package engine_test

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"

	"github.com/CDimonaco/varco/pkg/engine"
)

// A library caller builds a Snapshot from objects it already has, here typed in by hand, and
// asks one question.
func ExampleEvaluate() {
	pod := func(name, ip string) corev1.Pod {
		return corev1.Pod{
			Namespace: "shop", Name: name, Labels: map[string]string{"app": name},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: ip},
		}
	}
	denyAll := networkingv1.NetworkPolicy{
		Namespace: "shop", Name: "default-deny",
		Spec: networkingv1.NetworkPolicySpec{
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		},
	}
	snap := engine.Snapshot{
		Namespaces: []corev1.Namespace{{Name: "shop"}},
		Pods:       []corev1.Pod{pod("frontend", "10.0.0.1"), pod("backend", "10.0.0.2")},
		Policies:   []networkingv1.NetworkPolicy{denyAll},
	}

	verdict, err := engine.Evaluate(snap, engine.Query{
		Source:      engine.Target{Kind: engine.KindPod, Namespace: "shop", Name: "frontend"},
		Destination: engine.Target{Kind: engine.KindPod, Namespace: "shop", Name: "backend"},
		Port:        &engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
	})
	if err != nil {
		fmt.Println(err)

		return
	}

	fmt.Println(verdict.Result)
	fmt.Println(verdict.Summary)
	// Output:
	// NotReachable
	// frontend cannot reach backend on 8080/TCP: ingress blocked by shop/default-deny
}

// A what-if question: the same query on the snapshot and on the snapshot with a policy removed,
// as `--without-policy` does.
func ExampleCompare() {
	pod := func(name, ip string) corev1.Pod {
		return corev1.Pod{
			Namespace: "shop", Name: name, Labels: map[string]string{"app": name},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: ip},
		}
	}
	snap := engine.Snapshot{
		Namespaces: []corev1.Namespace{{Name: "shop"}},
		Pods:       []corev1.Pod{pod("frontend", "10.0.0.1"), pod("backend", "10.0.0.2")},
		Policies: []networkingv1.NetworkPolicy{
			{
				Namespace: "shop",
				Name:      "default-deny",
				Spec: networkingv1.NetworkPolicySpec{
					PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
				},
			},
		},
	}
	q := engine.Query{
		Source:      engine.Target{Kind: engine.KindPod, Namespace: "shop", Name: "frontend"},
		Destination: engine.Target{Kind: engine.KindPod, Namespace: "shop", Name: "backend"},
		Port:        &engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
	}

	after, err := engine.ApplyOverlay(snap, engine.Overlay{Removed: []string{"shop/default-deny"}})
	if err != nil {
		fmt.Println(err)

		return
	}
	beforeVerdict, err := engine.Evaluate(snap, q)
	if err != nil {
		fmt.Println(err)

		return
	}
	afterVerdict, err := engine.Evaluate(after, q)
	if err != nil {
		fmt.Println(err)

		return
	}
	cmp := engine.Compare(beforeVerdict, afterVerdict)

	fmt.Println(cmp.Before.Result, "->", cmp.After.Result)
	fmt.Println(len(cmp.Changed), "pair changed")
	// Output:
	// NotReachable -> Reachable
	// 1 pair changed
}
