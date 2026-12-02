//go:build e2e

// Package e2e_test checks varco against a real cluster: a kind cluster whose NetworkPolicies and
// ClusterNetworkPolicies are enforced by kube-network-policies, the upstream reference
// implementation, so every verdict can be compared with real traffic.
//
// Run it with `make e2e`. The suite creates the cluster and deletes it at the end; with
// VARCO_E2E_KEEP=1 the cluster is kept, and reused by the next run, for debugging.
package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/suite"
	"sigs.k8s.io/e2e-framework/support/kind"
)

const (
	clusterName = "varco-e2e"
	// readerUser is how the API server names the service account varco runs as.
	readerUser = "system:serviceaccount:varco-e2e-system:varco-reader"
	auditLog   = "/var/log/kubernetes/kube-apiserver-audit.log"
	// kindnetWithoutPolicies is the kindnet image upstream's CI runs to keep kindnet from
	// enforcing policies next to kube-network-policies, pinned by digest.
	kindnetWithoutPolicies = "docker.io/kindest/kindnetd:v20230809-80a64d96" +
		"@sha256:4a58d1cd2b45bf2460762a51a4aa9c80861f460af35800c05baab0573f923052"
)

// Suite owns the kind cluster for every e2e test.
type Suite struct {
	suite.Suite

	cluster *kind.Cluster
	// admin is the kubeconfig kind writes, used to set up workloads and policies.
	admin string
	// reader is a kubeconfig that holds only the read-only service account's token.
	reader string
	// varco is the kubectl-varco binary built from this checkout.
	varco string
}

func TestE2E(t *testing.T) {
	t.Parallel()
	suite.Run(t, new(Suite))
}

func (s *Suite) SetupSuite() {
	ctx := s.T().Context()
	dir := s.T().TempDir()

	// Without kind in PATH, e2e-framework would install an older kind on its own; the suite must
	// run the version pinned in .tool-versions.
	_, err := exec.LookPath("kind")
	s.Require().NoError(err, "kind is not in PATH; install the version in .tool-versions")

	// The kind provider of e2e-framework is used on its own, without the framework's TestMain
	// runner, so the suite stays a testify suite. An existing cluster with the same name is reused.
	s.cluster = kind.NewCluster(clusterName)
	// Registered before anything can fail: testify skips TearDownSuite when SetupSuite fails, and
	// a failed setup must not leave the cluster behind.
	s.T().Cleanup(s.deleteCluster)
	s.admin, err = s.cluster.CreateWithConfig(ctx, "testdata/kind-config.yaml")
	s.Require().NoError(err, "create kind cluster")
	s.installEnforcer()

	s.varco = filepath.Join(dir, "kubectl-varco")
	s.run("go", "build", "-o", s.varco, "../cmd/kubectl-varco")

	s.kubectl("apply", "-f", "testdata/reader.yaml")
	s.reader = filepath.Join(dir, "reader.kubeconfig")
	s.writeReaderKubeconfig()
}

// installEnforcer hands policy enforcement to kube-network-policies in the ClusterNetworkPolicy
// flavor, the way upstream's own CI does (.github/workflows/npa.yml in kube-network-policies
// v1.1.3): kindnet, kind's network plugin, is rolled back to a release that does not enforce
// policies, since the current one has no switch to turn its enforcement off, then the
// ClusterNetworkPolicy CRD and the enforcer are installed.
func (s *Suite) installEnforcer() {
	s.kubectl("-n", "kube-system", "set", "image", "daemonset/kindnet", "kindnet-cni="+kindnetWithoutPolicies)
	s.kubectl("-n", "kube-system", "rollout", "status", "daemonset/kindnet", "--timeout=180s")
	s.installClusterNetworkPolicyCRD()
	s.kubectl("apply", "-f", "testdata/kube-network-policies.yaml")
	s.kubectl("-n", "kube-system", "rollout", "status", "daemonset/kube-network-policies", "--timeout=180s")
}

// installClusterNetworkPolicyCRD installs the ClusterNetworkPolicy CRD and waits until the API
// server serves it.
func (s *Suite) installClusterNetworkPolicyCRD() {
	s.kubectl("apply", "-f", "testdata/clusternetworkpolicies-crd.yaml")
	s.kubectl("wait", "--for=condition=Established", "crd/clusternetworkpolicies.policy.networking.k8s.io",
		"--timeout=60s")
}

// deleteCluster deletes the kind cluster at the end of the run, unless VARCO_E2E_KEEP=1.
func (s *Suite) deleteCluster() {
	if os.Getenv("VARCO_E2E_KEEP") == "1" {
		s.T().Logf("keeping kind cluster %s; delete it with: kind delete cluster --name %s", clusterName, clusterName)

		return
	}
	if err := s.cluster.Destroy(context.WithoutCancel(s.T().Context())); err != nil {
		s.T().Errorf("delete kind cluster %s: %v", clusterName, err)
	}
}

// writeReaderKubeconfig writes a kubeconfig from scratch with the cluster's address and CA and
// the reader's token only, so nothing in it can reach the cluster as anyone else. The token goes
// into the file, never into a command line or a test message.
func (s *Suite) writeReaderKubeconfig() {
	server := s.kubectl("config", "view", "--raw", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}")
	ca := s.kubectl("config", "view", "--raw", "--minify",
		"-o", "jsonpath={.clusters[0].cluster.certificate-authority-data}")
	token, err := exec.CommandContext(s.T().Context(), "kubectl", "--kubeconfig", s.admin,
		"create", "token", "varco-reader", "-n", "varco-e2e-system", "--duration", "2h").Output()
	s.Require().NoError(err, "create the reader token")

	config := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: %[1]s
  cluster: {server: %q, certificate-authority-data: %q}
users:
- name: varco-reader
  user: {token: %q}
contexts:
- name: varco-reader
  context: {cluster: %[1]s, user: varco-reader}
current-context: varco-reader
`, clusterName, server, ca, strings.TrimSpace(string(token)))
	s.Require().NoError(os.WriteFile(s.reader, []byte(config), 0o600))
}

// allowReader grants the reader exactly what varco reads in namespace: get and list on its
// pods, Services, NetworkPolicies and workloads, and get on that one Namespace object.
func (s *Suite) allowReader(namespace string) {
	resources := "--resource=pods,services,networkpolicies.networking.k8s.io,deployments.apps," +
		"statefulsets.apps,daemonsets.apps,replicasets.apps,jobs.batch"
	sa := "--serviceaccount=varco-e2e-system:varco-reader"
	s.applyGenerated("create", "role", "varco-reader", "-n", namespace, "--verb=get,list", resources)
	s.applyGenerated("create", "rolebinding", "varco-reader", "-n", namespace, "--role=varco-reader", sa)
	s.applyGenerated("create", "clusterrole", "varco-reader-"+namespace, "--verb=get",
		"--resource=namespaces", "--resource-name="+namespace)
	s.applyGenerated("create", "clusterrolebinding", "varco-reader-"+namespace,
		"--clusterrole=varco-reader-"+namespace, sa)
}

// applyGenerated runs a kubectl create command as a dry run and applies its output, so the
// object is created or left as it is when the cluster is reused.
func (s *Suite) applyGenerated(args ...string) {
	s.applyYAML(s.kubectl(append(args, "--dry-run=client", "-o", "yaml")...))
}

// applyYAML applies a manifest given as text, as the cluster admin.
func (s *Suite) applyYAML(manifest string) {
	cmd := exec.CommandContext(s.T().Context(), "kubectl", "--kubeconfig", s.admin, "apply", "-f", "-")
	cmd.Stdin = strings.NewReader(manifest)
	out, err := cmd.CombinedOutput()
	s.Require().NoError(err, "kubectl apply:\n%s", out)
}

// applyIn creates namespace if needed, waits for its default service account, which pods need
// and the controller adds a moment after the namespace, and applies the manifest.
func (s *Suite) applyIn(namespace, manifest string) {
	s.applyGenerated("create", "namespace", namespace)
	s.kubectl("wait", "--for=create", "serviceaccount/default", "-n", namespace, "--timeout=60s")
	s.kubectl("apply", "-f", manifest)
}

// run executes a command and fails the test when it fails.
func (s *Suite) run(name string, args ...string) string {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(s.T().Context(), name, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	s.Require().NoError(cmd.Run(), "%s %s:\n%s", name, strings.Join(args, " "), stderr.String())

	return stdout.String()
}

// kubectl runs kubectl as the cluster admin.
func (s *Suite) kubectl(args ...string) string {
	return s.run("kubectl", append([]string{"--kubeconfig", s.admin}, args...)...)
}

// varcoRun runs kubectl-varco as the reader and returns its exit code and stdout.
func (s *Suite) varcoRun(args ...string) (int, string) {
	cmd := exec.CommandContext(s.T().Context(), s.varco, args...)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+s.reader)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()

	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, stdout.String()
	case errors.As(err, &exit):
		return exit.ExitCode(), stdout.String()
	default:
		s.Require().NoError(err, "run kubectl-varco: %s", stderr.String())

		return -1, ""
	}
}

// readerRequest is one audited request of the reader.
type readerRequest struct {
	Verb      string
	APIGroup  string
	Resource  string
	Namespace string
	Name      string
	// RequestURI is set for every request; a discovery request has no resource.
	RequestURI string
}

// auditLines reads the audit log of the control plane, one JSON event per line.
func (s *Suite) auditLines() []string {
	out := s.run("docker", "exec", clusterName+"-control-plane", "cat", auditLog)
	var lines []string
	scanner := bufio.NewScanner(strings.NewReader(out))
	scanner.Buffer(make([]byte, 0, 1<<20), 1<<24)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	s.Require().NoError(scanner.Err())

	return lines
}

// readerRequestsSince returns the reader's requests logged after the first mark lines of the
// audit log, so requests of earlier tests or of a reused cluster are left out.
func (s *Suite) readerRequestsSince(mark int) []readerRequest {
	var requests []readerRequest
	for _, line := range s.auditLines()[mark:] {
		var event struct {
			Verb       string `json:"verb"`
			RequestURI string `json:"requestURI"`
			User       struct {
				Username string `json:"username"`
			} `json:"user"`
			ObjectRef struct {
				APIGroup  string `json:"apiGroup"`
				Resource  string `json:"resource"`
				Namespace string `json:"namespace"`
				Name      string `json:"name"`
			} `json:"objectRef"`
		}
		s.Require().NoError(json.Unmarshal([]byte(line), &event))
		if event.User.Username == readerUser {
			requests = append(requests, readerRequest{
				Verb: event.Verb, APIGroup: event.ObjectRef.APIGroup, Resource: event.ObjectRef.Resource,
				Namespace: event.ObjectRef.Namespace, Name: event.ObjectRef.Name, RequestURI: event.RequestURI,
			})
		}
	}

	return requests
}

// assertOnlyReads checks what varco asked the API server for, between mark and now: something
// (so the check cannot pass on an empty log), only get and list, and only in namespaces (or the
// Namespace objects of namespaces), apart from the lists of cluster-scoped policies and the API
// discovery kubectl does to resolve their resource names. This is the read-only promise checked
// on the real API server.
func (s *Suite) assertOnlyReads(mark int, namespaces ...string) {
	// The cluster-scoped policies of the Network Policy API, the only objects varco lists outside
	// the query namespaces.
	clusterPolicyResources := []string{"clusternetworkpolicies", "adminnetworkpolicies", "baselineadminnetworkpolicies"}
	requests := s.readerRequestsSince(mark)
	s.NotEmpty(requests, "no request of the reader was audited: varco ran as someone else, or the audit log is off")
	for _, r := range requests {
		s.Contains([]string{"get", "list"}, r.Verb, "reader request %+v", r)
		switch {
		case r.Resource == "" && r.Verb == "get" && isDiscovery(r.RequestURI):
			continue
		case r.APIGroup == "policy.networking.k8s.io" && slices.Contains(clusterPolicyResources, r.Resource):
			s.Equal("list", r.Verb, "reader request %+v", r)
			s.Empty(r.Name, "reader request %+v", r)

			continue
		}
		if r.Resource == "namespaces" {
			s.Contains(namespaces, r.Name, "reader read a Namespace outside the query: %+v", r)
		} else {
			s.Contains(namespaces, r.Namespace, "reader read outside the query namespaces: %+v", r)
		}
	}
}

// isDiscovery reports whether uri is an API discovery request: /api or /apis, or a group or
// group version under /apis, with an optional query.
func isDiscovery(uri string) bool {
	path, _, _ := strings.Cut(uri, "?")

	return path == "/api" || path == "/apis" || strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/apis/")
}

// TestReaderHasNoOtherPermission checks the identity itself, as the admin impersonating the
// reader: `auth can-i` run as the reader is a request of its own and would show in its audit
// trail.
func (s *Suite) TestReaderHasNoOtherPermission() {
	for _, args := range [][]string{
		{"create", "networkpolicies", "-A"}, {"delete", "pods", "-A"}, {"patch", "deployments", "-A"},
		{"create", "pods/exec", "-A"}, {"get", "secrets", "-A"}, {"impersonate", "users"},
		{"list", "pods", "-n", "kube-system"},
		{"get", "clusternetworkpolicies.policy.networking.k8s.io"},
		{"watch", "clusternetworkpolicies.policy.networking.k8s.io"},
		{"create", "clusternetworkpolicies.policy.networking.k8s.io"},
		{"delete", "adminnetworkpolicies.policy.networking.k8s.io"},
		{"update", "baselineadminnetworkpolicies.policy.networking.k8s.io"},
		{"list", "networkpolicies.policy.networking.k8s.io"},
	} {
		cmd := exec.CommandContext(s.T().Context(), "kubectl", slices.Concat(
			[]string{"--kubeconfig", s.admin, "--as", readerUser, "auth", "can-i"}, args)...)
		out, _ := cmd.Output()
		s.Equal("no", strings.TrimSpace(string(out)), strings.Join(args, " "))
	}
	// The one cluster-wide grant: list on the cluster-scoped policies varco reads.
	out, _ := exec.CommandContext(s.T().Context(), "kubectl", "--kubeconfig", s.admin, "--as", readerUser,
		"auth", "can-i", "list", "clusternetworkpolicies.policy.networking.k8s.io").Output()
	s.Equal("yes", strings.TrimSpace(string(out)), "list clusternetworkpolicies")
}

// TestEnforcer checks the cluster itself, with traffic only: a NetworkPolicy blocks client to
// server, and an Admin-tier ClusterNetworkPolicy that accepts it lets it through. The connection
// opens only when kube-network-policies enforces ClusterNetworkPolicy and nothing else enforces
// NetworkPolicy, kindnet included, so a setup that drifted from that fails here.
func (s *Suite) TestEnforcer() {
	s.applyIn("enforcer", "testdata/enforcer.yaml")
	s.kubectl("wait", "--for=condition=Ready", "pod", "--all", "-n", "enforcer", "--timeout=180s")
	server := s.kubectl("get", "pod", "server", "-n", "enforcer", "-o", "jsonpath={.status.podIP}")
	port := jsonPort{Number: 8080, Protocol: "TCP"}

	s.expectConnection("enforcer", "client", server, port, false)
	s.kubectl("apply", "-f", "testdata/enforcer-accept.yaml")
	s.T().Cleanup(func() { s.kubectl("delete", "-f", "testdata/enforcer-accept.yaml") })
	s.expectConnection("enforcer", "client", server, port, true)
}

// TestSmoke asks two questions end to end: two pods are reachable without policies and not
// reachable once b denies all ingress, which shows varco read the policy from the cluster. Each
// time the reader only read the smoke namespace. Comparing verdicts with real traffic is the job
// of TestReachability.
func (s *Suite) TestSmoke() {
	s.applyIn("smoke", "testdata/smoke.yaml")
	s.allowReader("smoke")
	s.kubectl("wait", "--for=condition=Ready", "pod", "--all", "-n", "smoke", "--timeout=180s")

	s.Run("no policy", func() {
		mark := len(s.auditLines())
		s.Equal("Reachable", s.ask(0, "can-reach", "pod/a", "pod/b", "-n", "smoke", "--port", "80"))
		s.assertOnlyReads(mark, "smoke")
	})
	s.Run("b denies all ingress", func() {
		s.kubectl("apply", "-f", "testdata/smoke-deny-b.yaml")
		s.T().Cleanup(func() { s.kubectl("delete", "-f", "testdata/smoke-deny-b.yaml") })
		mark := len(s.auditLines())
		s.Equal("NotReachable", s.ask(1, "can-reach", "pod/a", "pod/b", "-n", "smoke", "--port", "80"))
		s.assertOnlyReads(mark, "smoke")
	})
}

// ask runs a varco query with -o json, checks its exit code and returns the verdict result.
func (s *Suite) ask(wantCode int, args ...string) string {
	code, stdout := s.varcoRun(append(args, "-o", "json")...)
	s.Require().Equal(wantCode, code, stdout)
	var doc struct {
		Verdict struct {
			Result string `json:"result"`
		} `json:"verdict"`
	}
	s.Require().NoError(json.Unmarshal([]byte(stdout), &doc))

	return doc.Verdict.Result
}
