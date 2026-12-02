//go:build e2e

package e2e_test

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// clusterCase is an Admin tier question on the shop application: the manifests to apply, the
// expected result and side states, and the rule the deciding side must name.
type clusterCase struct {
	name, want, sides string
	manifests         []string
	args              []string
	// direction is the side a ClusterNetworkPolicy took part in, layer the tier that decided
	// it, list the key of the side that holds rule, and rule the reference varco must report.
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
			tc.args = toService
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
			want: "NotReachable", sides: "Blocked/NotIsolated", args: toService,
			direction: "egress", layer: "Admin", list: "denying",
			rule: admin("deny-backend-ip", 0, "Deny", "deny-backend"),
		})
	})

	s.Run("reader without the cluster policy grant", s.readerWithoutClusterGrant)
	s.Run("without the Network Policy API", s.withoutNetworkPolicyAPI)
}

// checkClusterCase checks a verdict against traffic, then the tier and the rule on the side a
// ClusterNetworkPolicy took part in.
func (s *Suite) checkClusterCase(tc clusterCase) {
	doc := s.checkAgainstTraffic(tc.want, []string{"shop"}, tc.args...)
	s.Require().NotEmpty(doc.Verdict.Pairs)
	for _, pair := range doc.Verdict.Pairs {
		s.Equal(tc.sides, pair.Egress.State+"/"+pair.Ingress.State, "pair %s -> %s", pair.Source, pair.Destination)
		side := pair.Ingress
		if tc.direction == "egress" {
			side = pair.Egress
		}
		s.Require().NotNil(side.Layer, "%s side without a layer", tc.direction)
		s.Equal(tc.layer, *side.Layer)
		refs := map[string][]jsonRuleRef{"allowing": side.Allowing, "denying": side.Denying, "passed": side.Passed}
		s.Contains(refs[tc.list], tc.rule, "%s side %s", tc.direction, tc.list)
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
	s.T().Cleanup(s.installClusterNetworkPolicyCRD)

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
