//go:build e2e

package e2e_test

import (
	"encoding/json"
)

// comparisonDoc is the part of varco's overlay JSON the e2e cases read.
type comparisonDoc struct {
	Before struct {
		Result string `json:"result"`
	} `json:"before"`
	After struct {
		Result  string      `json:"result"`
		Summary string      `json:"summary"`
		Groups  []jsonGroup `json:"groups"`
	} `json:"after"`
	Changed []struct {
		Source      string `json:"source"`
		Destination string `json:"destination"`
	} `json:"changed"`
}

// askOverlay runs a what-if query as the reader, checks its exit code and that it only read
// namespaces, and returns the comparison.
func (s *Suite) askOverlay(wantCode int, namespaces []string, args ...string) comparisonDoc {
	mark := len(s.auditLines())
	code, stdout := s.varcoRun(append(args, "-o", "json")...)
	s.Require().Equal(wantCode, code, stdout)
	s.assertOnlyReads(mark, namespaces...)

	var doc comparisonDoc
	s.Require().NoError(json.Unmarshal([]byte(stdout), &doc))

	return doc
}

// TestWhatIf asks what-if questions and checks them twice: the cluster is not touched by the
// question, and once the change is really applied, the after verdict is what real
// traffic does.
func (s *Suite) TestWhatIf() {
	s.applyIn("shop", "testdata/shop.yaml")
	s.allowReader("shop")
	s.kubectl("wait", "--for=condition=Available", "deployment", "--all", "-n", "shop", "--timeout=300s")
	toService := []string{"can-reach", "deploy/frontend", "svc/backend", "-n", "shop", "--port", "80"}

	// An overlay policy replaces the cluster one.
	s.Run("overlay replaces a policy", func() {
		s.applyPolicy("testdata/policies/allow-frontend-8080.yaml")
		version := s.kubectl("get", "networkpolicy", "allow-frontend-8080", "-n", "shop",
			"-o", "jsonpath={.metadata.resourceVersion}")

		doc := s.askOverlay(1, []string{"shop"}, append(toService, "-f", "testdata/overlays/close-frontend.yaml")...)

		s.Equal("Reachable", doc.Before.Result)
		s.Equal("NotReachable", doc.After.Result)
		s.Len(doc.Changed, 1)
		// The question left the policy as it was, and the before verdict is today's traffic.
		s.Equal(version, s.kubectl("get", "networkpolicy", "allow-frontend-8080", "-n", "shop",
			"-o", "jsonpath={.metadata.resourceVersion}"))
		s.checkAgainstTraffic(doc.Before.Result, []string{"shop"}, toService...)

		// Applied for real, the change gives the after verdict, and traffic agrees.
		s.kubectl("apply", "-f", "testdata/overlays/close-frontend.yaml")
		s.checkAgainstTraffic(doc.After.Result, []string{"shop"}, toService...)
	})

	// An overlay policy that the cluster does not have is added.
	s.Run("overlay adds a policy", func() {
		s.T().
			Cleanup(func() { s.kubectl("delete", "--ignore-not-found", "-f", "testdata/policies/backend-deny-all.yaml") })

		doc := s.askOverlay(1, []string{"shop"}, append(toService, "-f", "testdata/policies/backend-deny-all.yaml")...)

		s.Equal("Reachable", doc.Before.Result)
		s.Equal("NotReachable", doc.After.Result)
		s.Empty(s.kubectl("get", "networkpolicy", "-n", "shop", "-o", "name"), "the question created a policy")
		s.checkAgainstTraffic(doc.Before.Result, []string{"shop"}, toService...)

		s.kubectl("apply", "-f", "testdata/policies/backend-deny-all.yaml")
		s.checkAgainstTraffic(doc.After.Result, []string{"shop"}, toService...)
	})

	// --without-policy leaves a policy out.
	s.Run("without a policy", func() {
		s.kubectl("apply", "-f", "testdata/policies/backend-deny-all.yaml")
		s.T().
			Cleanup(func() { s.kubectl("delete", "--ignore-not-found", "-f", "testdata/policies/backend-deny-all.yaml") })

		doc := s.askOverlay(0, []string{"shop"}, append(toService, "--without-policy", "shop/backend-deny-all")...)

		s.Equal("NotReachable", doc.Before.Result)
		s.Equal("Reachable", doc.After.Result)
		// The question left the policy in place, and the before verdict is today's traffic.
		s.kubectl("get", "networkpolicy", "backend-deny-all", "-n", "shop")
		s.checkAgainstTraffic(doc.Before.Result, []string{"shop"}, toService...)

		// Removed for real, the policy gives the after verdict, and traffic agrees.
		s.kubectl("delete", "-f", "testdata/policies/backend-deny-all.yaml")
		s.checkAgainstTraffic(doc.After.Result, []string{"shop"}, toService...)
	})

	// A workload that does not exist yet is evaluated from its template, then deployed.
	s.Run("new workload", func() {
		s.T().Cleanup(func() { s.kubectl("delete", "--ignore-not-found", "-f", "testdata/overlays/api.yaml") })
		toAPI := []string{"can-reach", "deploy/frontend", "deploy/api", "-n", "shop", "--port", "8080"}

		doc := s.askOverlay(0, []string{"shop"}, append(toAPI, "-f", "testdata/overlays/api.yaml")...)

		s.Equal("Reachable", doc.After.Result)
		s.Equal("NotDeployed", doc.After.Groups[1].Origin)

		s.kubectl("apply", "-f", "testdata/overlays/api.yaml")
		s.kubectl("rollout", "status", "deployment/api", "-n", "shop", "--timeout=180s")
		s.checkAgainstTraffic(doc.After.Result, []string{"shop"}, toAPI...)
	})

	// A rollout with new template labels, behind the Service too, then applied.
	s.Run("rollout with new labels", func() {
		s.applyPolicy("testdata/policies/deny-canary.yaml")
		s.T().Cleanup(func() {
			s.kubectl("apply", "-f", "testdata/shop.yaml")
			s.kubectl("rollout", "status", "deployment/backend", "-n", "shop", "--timeout=180s")
		})

		doc := s.askOverlay(1, []string{"shop"}, append(toService, "-f", "testdata/overlays/backend-canary.yaml")...)

		s.Equal("Reachable", doc.Before.Result)
		s.Equal("NotReachable", doc.After.Result)
		s.Equal("AfterRollout", doc.After.Groups[1].Origin)

		s.kubectl("apply", "-f", "testdata/overlays/backend-canary.yaml")
		s.kubectl("rollout", "status", "deployment/backend", "-n", "shop", "--timeout=180s")
		// rollout status returns once the new pod is ready, while the old one may still be
		// terminating, running and with an IP: varco rightly counts it, so wait until it is gone.
		s.kubectl("wait", "--for=delete", "pod", "-l", "app=backend,!track", "-n", "shop", "--timeout=180s")
		s.checkAgainstTraffic(doc.After.Result, []string{"shop"}, toService...)
	})

	// The reader cannot read namespace batch. A source described in a manifest
	// there is evaluated from its template, its egress side is unknown, and the verdict is
	// undetermined and names the namespace.
	s.Run("source the reader cannot read", func() {
		doc := s.askOverlay(3, []string{"shop", "batch"}, "can-reach", "deploy/job", "deploy/backend",
			"-n", "batch", "--to-namespace", "shop", "--port", "8080", "-f", "testdata/overlays/batch-job.yaml")

		s.Equal("Undetermined", doc.After.Result)
		s.Contains(doc.After.Summary, "batch")
	})
}
