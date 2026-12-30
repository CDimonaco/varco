//go:build e2e

package e2e_test

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// clusterCase is a question about the shop application with ClusterNetworkPolicies: the manifests
// to apply, the expected result and side states, and the rule the deciding side must name.
type clusterCase struct {
	name, want, sides string
	manifests         []string
	args              []string
	// namespaces are the ones the question may read.
	namespaces []string
	// direction is the side a ClusterNetworkPolicy took part in, layer the tier that decided
	// it, list the key of the side that holds rule, and rule the reference varco must report. An
	// empty list means no rule decided.
	direction, layer, list string
	rule                   jsonRuleRef
	// selecting is a NetworkPolicy that selects the deciding side. With layer Admin it was not
	// consulted.
	selecting string
}

// TestAdminTier asks the Admin tier questions of the shop application and compares each verdict
// with real connections. kube-network-policies enforces ClusterNetworkPolicy in the suite's
// cluster (see installEnforcer), so a mismatch is a varco bug. The rules follow the Network
// Policy API, apis/v1beta1/clusternetworkpolicy_types.go at v0.3.1.
func (s *Suite) TestAdminTier() {
	s.applyIn("shop", "testdata/shop.yaml")
	s.allowReader("shop")
	s.kubectl("wait", "--for=condition=Available", "deployment", "--all", "-n", "shop", "--timeout=300s")

	toService := []string{"can-reach", "deploy/frontend", "svc/backend", "-n", "shop", "--port", "80"}
	admin := func(policy string, rule int, action, name string) jsonRuleRef {
		return jsonRuleRef{Layer: "Admin", Policy: policy, Rule: rule, Action: action, RuleName: name}
	}
	cases := []clusterCase{
		{
			name: "admin deny overrides an allowing NetworkPolicy", want: "NotReachable", sides: "NotIsolated/Blocked",
			manifests: []string{"cluster/admin-deny-shop", "policies/allow-frontend-8080"},
			direction: "ingress", layer: "Admin", list: "denying",
			rule: admin("deny-shop-to-backend", 0, "Deny", "block-shop"), selecting: "shop/allow-frontend-8080",
		},
		{
			name: "admin accept, NetworkPolicy not consulted", want: "Reachable", sides: "NotIsolated/Allowed",
			manifests: []string{"cluster/admin-accept-frontend", "policies/backend-deny-all"},
			direction: "ingress", layer: "Admin", list: "allowing",
			rule: admin("accept-frontend", 0, "Accept", "accept-frontend"), selecting: "shop/backend-deny-all",
		},
		{
			name: "egress accept does not settle ingress", want: "NotReachable", sides: "Allowed/Blocked",
			manifests: []string{"cluster/admin-egress-accept", "policies/backend-deny-all"},
			direction: "egress", layer: "Admin", list: "allowing",
			rule: admin("frontend-egress", 0, "Accept", ""),
		},
		{
			name: "pass hands the decision to the NetworkPolicy", want: "Reachable", sides: "NotIsolated/Allowed",
			manifests: []string{"cluster/admin-pass", "policies/allow-frontend-8080"},
			direction: "ingress", layer: "NetworkPolicy", list: "passed",
			rule: admin("pass-shop", 0, "Pass", "pass-shop"), selecting: "shop/allow-frontend-8080",
		},
		{
			name: "pass into a blocking NetworkPolicy", want: "NotReachable", sides: "NotIsolated/Blocked",
			manifests: []string{"cluster/admin-pass", "policies/backend-deny-all"},
			direction: "ingress", layer: "NetworkPolicy", list: "passed",
			rule: admin("pass-shop", 0, "Pass", "pass-shop"), selecting: "shop/backend-deny-all",
		},
		{
			name: "lower priority value decides", want: "NotReachable", sides: "NotIsolated/Blocked",
			manifests: []string{"cluster/admin-priorities"},
			direction: "ingress", layer: "Admin", list: "denying",
			rule: admin("deny-first", 0, "Deny", "deny-frontend"),
		},
		{
			name: "first matching rule decides", want: "Reachable", sides: "NotIsolated/Allowed",
			manifests: []string{"cluster/admin-rule-order", "policies/backend-deny-all"},
			direction: "ingress", layer: "Admin", list: "allowing",
			rule: admin("rule-order", 1, "Accept", "accept-frontend"),
		},
	}
	for _, tc := range cases {
		s.Run(tc.name, func() {
			for _, m := range tc.manifests {
				s.applyPolicy("testdata/" + m + ".yaml")
			}
			tc.args, tc.namespaces = toService, []string{"shop"}
			s.checkClusterCase(tc)
		})
	}

	s.Run("network peer matches a pod IP", func() {
		// Unlike a NetworkPolicy ipBlock, a networks peer matches pod IPs by definition.
		ip := strings.TrimSpace(
			s.kubectl("get", "pods", "-n", "shop", "-l", "app=backend", "-o", "jsonpath={.items[0].status.podIP}"),
		)
		s.applyYAML(fmt.Sprintf(`apiVersion: policy.networking.k8s.io/v1beta1
kind: ClusterNetworkPolicy
metadata: {name: deny-backend-ip}
spec:
  tier: Admin
  priority: 10
  subject:
    pods:
      namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: shop}}
      podSelector: {matchLabels: {app: frontend}}
  egress:
    - name: deny-backend
      action: Deny
      to: [{networks: [%s/32]}]
`, ip))
		s.T().Cleanup(func() { s.kubectl("delete", "clusternetworkpolicy", "deny-backend-ip") })
		s.checkClusterCase(clusterCase{
			want: "NotReachable", sides: "Blocked/NotIsolated", args: toService, namespaces: []string{"shop"},
			direction: "egress", layer: "Admin", list: "denying",
			rule: admin("deny-backend-ip", 0, "Deny", "deny-backend"),
		})
	})

	s.Run("reader without the cluster policy grant", s.readerWithoutClusterGrant)
	s.Run("without the Network Policy API", s.withoutNetworkPolicyAPI)
}

// TestBaselineTier asks about pods a NetworkPolicy selects and pods none selects, with Baseline
// tier policies, and compares each verdict with real connections. Per the Tier documentation of
// apis/v1beta1/clusternetworkpolicy_types.go at v0.3.1, the Baseline tier decides only for pods no
// NetworkPolicy selects; what it does not decide is allowed by default.
func (s *Suite) TestBaselineTier() {
	s.applyIn("shop", "testdata/shop.yaml")
	s.applyIn("web", "testdata/web.yaml")
	s.allowReader("shop")
	s.allowReader("web")
	s.kubectl("wait", "--for=condition=Available", "deployment", "--all", "-n", "shop", "--timeout=300s")
	s.kubectl("wait", "--for=condition=Ready", "pod", "--all", "-n", "web", "--timeout=300s")

	fromWeb := []string{"can-reach", "pod/client", "svc/backend", "-n", "web", "--to-namespace", "shop", "--port", "80"}
	fromShop := []string{"can-reach", "deploy/frontend", "svc/backend", "-n", "shop", "--port", "80"}
	both := []string{"shop", "web"}
	cases := []clusterCase{
		{
			name: "baseline denies another namespace", want: "NotReachable", sides: "NotIsolated/Blocked",
			manifests: []string{"cluster/baseline-deny-other-namespaces"}, args: fromWeb, namespaces: both,
			direction: "ingress", layer: "Baseline", list: "denying",
			rule: jsonRuleRef{
				Layer: "Baseline", Policy: "baseline-own-namespace", Action: "Deny", RuleName: "deny-other-namespaces",
			},
		},
		{
			name:       "a NetworkPolicy decides before the baseline",
			want:       "Reachable",
			sides:      "NotIsolated/Allowed",
			manifests:  []string{"cluster/baseline-deny-other-namespaces", "policies/backend-from-web"},
			args:       fromWeb,
			namespaces: both,
			direction:  "ingress",
			layer:      "NetworkPolicy",
			list:       "allowing",
			rule: jsonRuleRef{
				Layer:  "NetworkPolicy",
				Policy: "shop/backend-from-web",
			},
			selecting: "shop/backend-from-web",
		},
		{
			name: "a baseline pass falls to the default", want: "Reachable", sides: "NotIsolated/NotIsolated",
			manifests: []string{"cluster/baseline-pass-web"}, args: fromWeb, namespaces: both,
			direction: "ingress", layer: "Default", list: "passed",
			rule: jsonRuleRef{Layer: "Baseline", Policy: "baseline-pass-web", Action: "Pass", RuleName: "pass-web"},
		},
		{
			name: "no rule matches", want: "Reachable", sides: "NotIsolated/NotIsolated",
			manifests: []string{"cluster/baseline-deny-other-namespaces"}, args: fromShop, namespaces: []string{"shop"},
			direction: "ingress", layer: "Default",
		},
	}
	for _, tc := range cases {
		s.Run(tc.name, func() {
			for _, m := range tc.manifests {
				s.applyPolicy("testdata/" + m + ".yaml")
			}
			s.checkClusterCase(tc)
		})
	}

	// The policies name ports the backend does not declare: varco must split the ports where the
	// policies do, not only at the container ports.
	s.Run("ports decided by three tiers", func() {
		s.applyPolicy("testdata/cluster/tiered-ports.yaml")
		s.applyPolicy("testdata/policies/backend-allow-range.yaml")

		pair := s.checkPortSet(portCase{
			tcp: []portRange{{9000, 9049}, {9051, 9100}}, open: []int32{9090}, closed: []int32{9050, 8080},
		})

		s.Contains(pair.Ingress.Denying, jsonRuleRef{
			Layer: "Admin", Policy: "admin-no-9050", Action: "Deny", RuleName: "no-9050",
		})
		s.Require().NotNil(pair.Ingress.Layer)
		s.Equal("NetworkPolicy", *pair.Ingress.Layer)
		s.Require().NotEmpty(pair.Ingress.Allowing)
		for _, r := range pair.Ingress.Allowing {
			s.Equal("shop/backend-allow-range", r.Policy, "the NetworkPolicy allowed the listed ports")
		}
	})
	s.Run("ports the baseline leaves to the default", func() {
		s.applyPolicy("testdata/cluster/baseline-no-7070.yaml")

		pair := s.checkPortSet(portCase{
			tcp: []portRange{{1, 7069}, {7071, 65535}}, all: true, open: []int32{8080}, closed: []int32{7070},
		})

		s.Contains(pair.Ingress.Denying, jsonRuleRef{
			Layer: "Baseline", Policy: "baseline-no-7070", Action: "Deny", RuleName: "no-7070",
		})
	})
}

// TestWhatIfClusterPolicies asks what-if questions about ClusterNetworkPolicies and checks them
// twice: the cluster is not touched by the question, and once the change is really applied, the
// after verdict is what real traffic does.
func (s *Suite) TestWhatIfClusterPolicies() {
	s.applyIn("shop", "testdata/shop.yaml")
	s.allowReader("shop")
	s.kubectl("wait", "--for=condition=Available", "deployment", "--all", "-n", "shop", "--timeout=300s")
	toService := []string{"can-reach", "deploy/frontend", "svc/backend", "-n", "shop", "--port", "80"}

	// An overlay replaces the cluster policy.
	s.Run("overlay replaces a cluster policy", func() {
		s.applyPolicy("testdata/cluster/admin-deny-shop.yaml")
		// backend-deny-all denies everything, so the after verdict is Reachable only if the
		// Accept rule is really evaluated, not if the cluster policy was just dropped.
		s.applyPolicy("testdata/policies/backend-deny-all.yaml")
		version := s.kubectl("get", "clusternetworkpolicies.policy.networking.k8s.io", "deny-shop-to-backend",
			"-o", "jsonpath={.metadata.resourceVersion}")

		doc := s.askOverlay(0, []string{"shop"},
			append(toService, "-f", "testdata/overlays/accept-shop-to-backend.yaml")...)

		s.Equal("NotReachable", doc.Before.Result)
		s.Equal("Reachable", doc.After.Result)
		s.Len(doc.Changed, 1)
		// The question left the policy as it was, and the before verdict is today's traffic.
		s.Equal(version, s.kubectl("get", "clusternetworkpolicies.policy.networking.k8s.io", "deny-shop-to-backend",
			"-o", "jsonpath={.metadata.resourceVersion}"))
		s.checkAgainstTraffic(doc.Before.Result, []string{"shop"}, toService...)

		// Applied for real, the change gives the after verdict, and traffic agrees.
		s.kubectl("apply", "-f", "testdata/overlays/accept-shop-to-backend.yaml")
		s.checkAgainstTraffic(doc.After.Result, []string{"shop"}, toService...)
	})

	// An overlay policy that the cluster does not have is added.
	s.Run("overlay adds a cluster policy", func() {
		s.T().Cleanup(func() {
			s.kubectl("delete", "--ignore-not-found", "-f", "testdata/cluster/admin-deny-shop.yaml")
		})

		doc := s.askOverlay(1, []string{"shop"}, append(toService, "-f", "testdata/cluster/admin-deny-shop.yaml")...)

		s.Equal("Reachable", doc.Before.Result)
		s.Equal("NotReachable", doc.After.Result)
		s.Len(doc.Changed, 1)
		// The after verdict names the cluster policy the overlay added.
		s.Contains(doc.After.Summary, "deny-shop-to-backend")
		// The question did not create the policy, and the before verdict is today's traffic.
		s.Empty(s.kubectl("get", "clusternetworkpolicies.policy.networking.k8s.io", "-o", "name"),
			"the question created a policy")
		s.checkAgainstTraffic(doc.Before.Result, []string{"shop"}, toService...)

		// Applied for real, the change gives the after verdict, and traffic agrees.
		s.kubectl("apply", "-f", "testdata/cluster/admin-deny-shop.yaml")
		s.checkAgainstTraffic(doc.After.Result, []string{"shop"}, toService...)
	})

	// --without-cluster-policy leaves a cluster policy out.
	s.Run("without a cluster policy", func() {
		// The policy is deleted for real below, so the cleanup must tolerate it being gone.
		s.T().Cleanup(func() {
			s.kubectl("delete", "--ignore-not-found", "-f", "testdata/cluster/admin-deny-shop.yaml")
		})
		s.kubectl("apply", "-f", "testdata/cluster/admin-deny-shop.yaml")
		s.applyPolicy("testdata/policies/allow-frontend-8080.yaml")
		version := s.kubectl("get", "clusternetworkpolicies.policy.networking.k8s.io", "deny-shop-to-backend",
			"-o", "jsonpath={.metadata.resourceVersion}")

		doc := s.askOverlay(0, []string{"shop"},
			append(toService, "--without-cluster-policy", "deny-shop-to-backend")...)

		s.Equal("NotReachable", doc.Before.Result)
		s.Equal("Reachable", doc.After.Result)
		s.Len(doc.Changed, 1)
		// The question left the policy in place, and the before verdict is today's traffic.
		s.Equal(version, s.kubectl("get", "clusternetworkpolicies.policy.networking.k8s.io", "deny-shop-to-backend",
			"-o", "jsonpath={.metadata.resourceVersion}"))
		s.checkAgainstTraffic(doc.Before.Result, []string{"shop"}, toService...)

		// Deleted for real, the change gives the after verdict, and traffic agrees.
		s.kubectl("delete", "-f", "testdata/cluster/admin-deny-shop.yaml")
		s.checkAgainstTraffic(doc.After.Result, []string{"shop"}, toService...)
	})
}

// checkClusterCase checks a verdict against traffic, then the tier and the rule on the side a
// ClusterNetworkPolicy took part in.
func (s *Suite) checkClusterCase(tc clusterCase) {
	doc := s.checkAgainstTraffic(tc.want, tc.namespaces, tc.args...)
	s.Require().NotEmpty(doc.Verdict.Pairs)
	for _, pair := range doc.Verdict.Pairs {
		s.Equal(tc.sides, pair.Egress.State+"/"+pair.Ingress.State, "pair %s -> %s", pair.Source, pair.Destination)
		side := pair.Ingress
		if tc.direction == "egress" {
			side = pair.Egress
		}
		s.Require().NotNil(side.Layer, "%s side without a layer", tc.direction)
		s.Equal(tc.layer, *side.Layer)
		s.NotEmpty(side.ClusterSelecting, "the ClusterNetworkPolicy is listed even when it was not consulted")
		refs := map[string][]jsonRuleRef{"allowing": side.Allowing, "denying": side.Denying, "passed": side.Passed}
		if tc.list == "" {
			s.Empty(slices.Concat(side.Allowing, side.Denying, side.Passed))
		} else {
			s.Contains(refs[tc.list], tc.rule, "%s side %s", tc.direction, tc.list)
		}
		if tc.selecting != "" {
			s.Contains(side.Selecting, tc.selecting)
		}
	}
}

// readerWithoutClusterGrant takes the reader's list on the cluster-scoped policies away: with a
// ClusterNetworkPolicy installed, varco cannot know the answer and says so with exit code 3.
func (s *Suite) readerWithoutClusterGrant() {
	s.applyPolicy("testdata/cluster/admin-deny-shop.yaml")
	s.kubectl("delete", "clusterrolebinding", "varco-reader-cluster-policies")
	s.T().Cleanup(func() {
		s.kubectl("apply", "-f", "testdata/reader.yaml")
		s.waitReaderCan("yes", "list", "clusternetworkpolicies.policy.networking.k8s.io")
	})
	s.waitReaderCan("no", "list", "clusternetworkpolicies.policy.networking.k8s.io")

	mark := len(s.auditLines())
	code, stdout := s.varcoRun(
		"can-reach",
		"deploy/frontend",
		"svc/backend",
		"-n",
		"shop",
		"--port",
		"80",
		"-o",
		"json",
	)
	s.Require().Equal(3, code, stdout)
	var doc verdictDoc
	s.Require().NoError(json.Unmarshal([]byte(stdout), &doc))
	s.Equal("Undetermined", doc.Verdict.Result)
	s.Require().NotEmpty(doc.Verdict.Pairs)
	for _, pair := range doc.Verdict.Pairs {
		s.Equal("Undetermined", pair.Result)
		s.Contains(pair.Ingress.Missing, jsonMissing{Kind: "ClusterNetworkPolicy"})
	}
	s.assertOnlyReads(mark, "shop")
}

// waitReaderCan waits until the authorizer gives answer to the reader for verb on resource:
// RBAC changes reach the authorizer through a cache.
func (s *Suite) waitReaderCan(answer, verb, resource string) {
	s.Require().Eventually(func() bool {
		out, _ := exec.CommandContext(s.T().Context(), "kubectl", "--kubeconfig", s.admin, "--as", readerUser,
			"auth", "can-i", verb, resource).Output()

		return strings.TrimSpace(string(out)) == answer
	}, 30*time.Second, time.Second, "reader can-i %s %s never became %s", verb, resource, answer)
}

// withoutNetworkPolicyAPI removes the ClusterNetworkPolicy CRD: varco must answer as it does on
// a cluster that never had the API, with no layer or cluster keys on any side, and still match
// real traffic. The CRD is installed again afterwards.
func (s *Suite) withoutNetworkPolicyAPI() {
	toService := []string{"can-reach", "deploy/frontend", "svc/backend", "-n", "shop", "--port", "80"}
	// One question first, so kubectl's discovery cache names the resource when it is removed: the
	// lists then answer NotFound, the path users hit right after removing the CRD.
	s.ask(0, toService...)
	crd := "crd/clusternetworkpolicies.policy.networking.k8s.io"
	s.kubectl("delete", crd, "--wait")
	s.T().Cleanup(func() {
		s.installClusterNetworkPolicyCRD()
		// While the CRD is gone the enforcer retries its watch less and less often. A restart makes
		// it read the policies at once, so the next test does not wait for the next retry.
		s.kubectl("-n", "kube-system", "rollout", "restart", "daemonset/kube-network-policies")
		s.kubectl("-n", "kube-system", "rollout", "status", "daemonset/kube-network-policies", "--timeout=180s")
	})

	toPort9090 := []string{"can-reach", "deploy/frontend", "deploy/backend", "-n", "shop", "--port", "9090"}
	s.applyPolicy("testdata/policies/allow-frontend-8080.yaml")
	for want, args := range map[string][]string{"Reachable": toService, "NotReachable": toPort9090} {
		doc := s.checkAgainstTraffic(want, []string{"shop"}, args...)
		for _, pair := range doc.Verdict.Pairs {
			for _, side := range []jsonSide{pair.Egress, pair.Ingress} {
				s.Nil(side.Layer)
				s.Empty(side.ClusterSelecting)
				s.Empty(side.Missing)
			}
		}
		// The text output names no tier and no cluster policy either.
		code, text := s.varcoRun(args...)
		s.Equal(map[string]int{"Reachable": 0, "NotReachable": 1}[want], code, text)
		for _, word := range []string{"admin policy", "baseline policy", "ClusterNetworkPolicy", "not consulted"} {
			s.NotContains(text, word)
		}
	}
}
