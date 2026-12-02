//go:build e2e

package e2e_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// verdictDoc is the part of varco's JSON output the e2e cases read.
type verdictDoc struct {
	Query struct {
		Destination struct {
			Kind string `json:"kind"`
		} `json:"destination"`
		Port    jsonPort  `json:"port"`
		PodPort *jsonPort `json:"podPort"`
	} `json:"query"`
	Verdict struct {
		Result   string      `json:"result"`
		Warnings []string    `json:"warnings"`
		Groups   []jsonGroup `json:"groups"`
		Pairs    []jsonPair  `json:"pairs"`
	} `json:"verdict"`
}

type jsonPort struct {
	Number   int32  `json:"number"`
	Protocol string `json:"protocol"`
}

type jsonGroup struct {
	ID        string `json:"id"`
	Namespace string `json:"namespace"`
	Origin    string `json:"origin"`
	Pods      []struct {
		Name string   `json:"name"`
		IPs  []string `json:"ips"`
	} `json:"pods"`
}

type jsonPair struct {
	Source      string   `json:"source"`
	Destination string   `json:"destination"`
	Result      string   `json:"result"`
	SelfTraffic bool     `json:"selfTraffic"`
	Egress      jsonSide `json:"egress"`
	Ingress     jsonSide `json:"ingress"`
}

type jsonSide struct {
	State string `json:"state"`
	// Layer is nil on a side no ClusterNetworkPolicy takes part in.
	Layer            *string       `json:"layer"`
	Selecting        []string      `json:"selecting"`
	Allowing         []jsonRuleRef `json:"allowing"`
	Denying          []jsonRuleRef `json:"denying"`
	Passed           []jsonRuleRef `json:"passed"`
	Missing          []jsonMissing `json:"missing"`
	ClusterSelecting []struct {
		Name string `json:"name"`
	} `json:"clusterSelecting"`
}

type jsonMissing struct {
	Kind string `json:"kind"`
}

type jsonRuleRef struct {
	Layer    string `json:"layer"`
	Policy   string `json:"policy"`
	Rule     int    `json:"rule"`
	Action   string `json:"action"`
	RuleName string `json:"ruleName"`
}

// TestReachability asks the main reachability questions on the cluster and compares each verdict
// with real connections between the pods it is about. kube-network-policies
// enforces the policies, so a mismatch is a varco bug.
func (s *Suite) TestReachability() {
	s.applyIn("shop", "testdata/shop.yaml")
	s.applyIn("web", "testdata/web.yaml")
	s.allowReader("shop")
	s.allowReader("web")
	s.kubectl("wait", "--for=condition=Available", "deployment", "--all", "-n", "shop", "--timeout=300s")
	s.kubectl("wait", "--for=condition=Ready", "pod", "--all", "-n", "web", "--timeout=300s")

	toService := []string{"can-reach", "deploy/frontend", "svc/backend", "-n", "shop", "--port", "80"}
	toPort9090 := []string{"can-reach", "deploy/frontend", "deploy/backend", "-n", "shop", "--port", "9090"}
	fromWeb := []string{"can-reach", "pod/client", "svc/backend", "-n", "web", "--to-namespace", "shop", "--port", "80"}
	// sides is the expected "egress/ingress" state of every pair, and policy the policy the
	// deciding side must name.
	cases := []struct {
		name, policy, want, sides string
		args, namespaces          []string
	}{
		{"no policy", "", "Reachable", "NotIsolated/NotIsolated", toService, []string{"shop"}},
		{
			"allowed by an ingress rule",
			"allow-frontend-8080",
			"Reachable",
			"NotIsolated/Allowed",
			toService,
			[]string{"shop"},
		},
		{
			"port the rule does not allow",
			"allow-frontend-8080",
			"NotReachable",
			"NotIsolated/Blocked",
			toPort9090,
			[]string{"shop"},
		},
		{
			"egress allows only DNS",
			"frontend-dns-only",
			"NotReachable",
			"Blocked/NotIsolated",
			toService,
			[]string{"shop"},
		},
		{
			"service port closed, pod port open",
			"backend-allow-9090-only",
			"NotReachable",
			"NotIsolated/Blocked",
			toService,
			[]string{"shop"},
		},
		{
			"other port of the same pods open",
			"backend-allow-9090-only",
			"Reachable",
			"NotIsolated/Allowed",
			toPort9090,
			[]string{"shop"},
		},
		{
			"another namespace allowed",
			"backend-from-web",
			"Reachable",
			"NotIsolated/Allowed",
			fromWeb,
			[]string{"shop", "web"},
		},
		{
			"same namespace not allowed",
			"backend-from-web",
			"NotReachable",
			"NotIsolated/Blocked",
			toService,
			[]string{"shop"},
		},
		{
			"policy port on another protocol",
			"backend-udp-8080",
			"NotReachable",
			"NotIsolated/Blocked",
			toService,
			[]string{"shop"},
		},
		{"named policy port", "backend-named-http", "Reachable", "NotIsolated/Allowed", toService, []string{"shop"}},
	}
	for _, tc := range cases {
		s.Run(tc.name, func() {
			if tc.policy != "" {
				s.applyPolicy("testdata/policies/" + tc.policy + ".yaml")
			}
			doc := s.checkAgainstTraffic(tc.want, tc.namespaces, tc.args...)

			// Service port 80 is evaluated as the backend's pod port 8080.
			if slices.Contains(tc.args, "svc/backend") {
				s.Require().NotNil(doc.Query.PodPort)
				s.Equal(int32(8080), doc.Query.PodPort.Number)
			}
			s.Require().NotEmpty(doc.Verdict.Pairs)
			for _, pair := range doc.Verdict.Pairs {
				s.Equal(
					tc.sides,
					pair.Egress.State+"/"+pair.Ingress.State,
					"pair %s -> %s",
					pair.Source,
					pair.Destination,
				)
				if tc.policy != "" {
					s.Contains(slices.Concat(pair.Egress.Selecting, pair.Ingress.Selecting), "shop/"+tc.policy)
				}
			}
		})
	}

	s.Run("ipBlock on a pod IP", s.ipBlockOnPodIP)
}

// ipBlockOnPodIP allows the frontend into the backend by the frontend pod's IP. Upstream leaves
// it to the network plugin whether ipBlock applies to pod IPs; kube-network-policies applies it,
// and varco says reachable with a warning.
func (s *Suite) ipBlockOnPodIP() {
	ip := strings.TrimSpace(
		s.kubectl("get", "pods", "-n", "shop", "-l", "app=frontend", "-o", "jsonpath={.items[0].status.podIP}"),
	)
	policy := fmt.Sprintf(`apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: backend-from-frontend-ip, namespace: shop}
spec:
  podSelector: {matchLabels: {app: backend}}
  policyTypes: [Ingress]
  ingress:
    - from: [{ipBlock: {cidr: %s/32}}]
`, ip)
	s.applyYAML(policy)
	s.T().Cleanup(func() { s.kubectl("delete", "networkpolicy", "backend-from-frontend-ip", "-n", "shop") })

	doc := s.checkAgainstTraffic("Reachable", []string{"shop"},
		"can-reach", "deploy/frontend", "svc/backend", "-n", "shop", "--port", "80")
	s.Contains(strings.Join(doc.Verdict.Warnings, "\n"), "matched a pod IP")
}

// applyPolicy applies a policy manifest for the current subtest and deletes it afterwards.
func (s *Suite) applyPolicy(path string) {
	s.kubectl("apply", "-f", path)
	s.T().Cleanup(func() { s.kubectl("delete", "-f", path) })
}

// checkAgainstTraffic asks varco, checks the result, its exit code and that the reader only read
// namespaces, then tries a real connection from every source pod to every destination pod of
// every pair and requires the outcome varco's verdict implies.
func (s *Suite) checkAgainstTraffic(want string, namespaces []string, args ...string) verdictDoc {
	mark := len(s.auditLines())
	code, stdout := s.varcoRun(append(args, "-o", "json")...)
	s.Require().Equal(map[string]int{"Reachable": 0, "NotReachable": 1}[want], code, stdout)

	var doc verdictDoc
	s.Require().NoError(json.Unmarshal([]byte(stdout), &doc))
	s.Require().Equal(want, doc.Verdict.Result, doc.Verdict)
	s.assertOnlyReads(mark, namespaces...)

	// Probes go to pod IPs, so a Service query needs the pod port varco evaluated. varco leaves it
	// out when the pods behind the Service use different ports, which no case here does.
	port := doc.Query.Port
	if doc.Query.Destination.Kind == "Service" {
		s.Require().NotNil(doc.Query.PodPort, "Service query without a pod port")
		port = *doc.Query.PodPort
	}
	groups := map[string]jsonGroup{}
	for _, g := range doc.Verdict.Groups {
		groups[g.ID] = g
	}
	probes := 0
	for _, pair := range doc.Verdict.Pairs {
		src, dst := groups[pair.Source], groups[pair.Destination]
		if pair.SelfTraffic || src.Origin != "Running" || dst.Origin != "Running" {
			continue
		}
		for _, from := range src.Pods {
			for _, to := range dst.Pods {
				s.expectConnection(src.Namespace, from.Name, to.IPs[0], port, pair.Result == "Reachable")
				probes++
			}
		}
	}
	s.Require().Positive(probes, "no pair was probed")

	return doc
}

// expectConnection tries a connection from a pod with agnhost connect, as the upstream suite
// probes. A reachable pair must connect; a blocked one must time out, which is how a policy drop
// shows: a refused connection or a failed exec means the probe measured something else. The
// outcome must appear within 20 seconds, while policy changes reach the data path, and then hold
// for 3, so the state left by the previous case cannot answer for this one.
func (s *Suite) expectConnection(namespace, pod, ip string, port jsonPort, connected bool) {
	target := fmt.Sprintf("%s:%d", ip, port.Number)
	if strings.Contains(ip, ":") {
		target = fmt.Sprintf("[%s]:%d", ip, port.Number)
	}
	want := "TIMEOUT"
	if connected {
		want = "CONNECTED"
	}
	probe := func() string {
		cmd := exec.CommandContext(s.T().Context(), "kubectl", "--kubeconfig", s.admin, "exec", "-n", namespace, pod,
			"--", "/agnhost", "connect", target, "--timeout=1s", "--protocol="+strings.ToLower(port.Protocol))
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if cmd.Run() == nil {
			return "CONNECTED"
		}

		// agnhost's outcome is the first line; kubectl adds one of its own about the exit code.
		first, _, _ := strings.Cut(stderr.String(), "\n")

		return first
	}
	got := probe()
	for range 20 {
		if got == want {
			break
		}
		time.Sleep(time.Second)
		got = probe()
	}
	s.Require().Equal(want, got, "%s/%s -> %s: the probe disagrees with varco", namespace, pod, target)
	for range 3 {
		time.Sleep(time.Second)
		s.Require().Equal(want, probe(), "%s/%s -> %s: the outcome did not hold", namespace, pod, target)
	}
}
