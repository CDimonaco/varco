//go:build e2e

package e2e_test

import (
	"encoding/json"
)

// portCase is a question without --port from the frontend to the backend of the shop application.
type portCase struct {
	name, policy string
	code         int
	// tcp is the expected TCP part of the pair's set; all means every UDP and SCTP port is allowed
	// too, and otherwise none is.
	tcp          []portRange
	all          bool
	open, closed []int32
}

// TestReachablePorts asks for the reachable ports without --port and checks the reported set with
// real connections on each port the policies name and on one they do not.
func (s *Suite) TestReachablePorts() {
	s.applyIn("shop", "testdata/shop.yaml")
	s.allowReader("shop")
	s.kubectl("wait", "--for=condition=Available", "deployment", "--all", "-n", "shop", "--timeout=300s")

	cases := []portCase{
		// 7070 is named by no policy: nothing listens there, so only a policy drop
		// gives the timeout the probe requires.
		{"listed ports", "backend-allow-8080-9090", 0, []portRange{{8080, 8080}, {9090, 9090}}, false,
			[]int32{8080, 9090}, []int32{7070}},
		{"range", "backend-allow-range", 0, []portRange{{9000, 9100}}, false, []int32{9090}, []int32{8080}},
		{"nothing isolated", "", 0, []portRange{{1, 65535}}, true, []int32{8080, 9090}, nil},
		{"nothing allowed", "backend-deny-all", 1, nil, false, nil, []int32{8080, 9090}},
	}
	for _, tc := range cases {
		s.Run(tc.name, func() {
			if tc.policy != "" {
				s.applyPolicy("testdata/policies/" + tc.policy + ".yaml")
			}
			s.checkPortSet(tc)
		})
	}
}

// checkPortSet asks for the reachable ports, compares the reported set with tc and with real
// connections, and returns the pair.
func (s *Suite) checkPortSet(tc portCase) jsonPair {
	mark := len(s.auditLines())
	code, stdout := s.varcoRun("can-reach", "deploy/frontend", "deploy/backend", "-n", "shop", "-o", "json")
	s.Require().Equal(tc.code, code, stdout)
	s.assertOnlyReads(mark, "shop")

	var doc struct {
		Verdict struct {
			Groups []jsonGroup `json:"groups"`
			Pairs  []struct {
				jsonPair

				Ports map[string][]portRange `json:"ports"`
			} `json:"pairs"`
		} `json:"verdict"`
	}
	s.Require().NoError(json.Unmarshal([]byte(stdout), &doc))
	s.Require().Len(doc.Verdict.Pairs, 1)
	pair := doc.Verdict.Pairs[0]
	// The set is always there, {} when empty: a missing field would be a different answer.
	s.Require().NotNil(pair.Ports, "pair without ports")
	s.Equal(tc.tcp, pair.Ports["TCP"])
	// Every other port and protocol is blocked, or, with no isolation, all of them are open.
	var other []portRange
	if tc.all {
		other = []portRange{{1, 65535}}
	}
	s.Equal(other, pair.Ports["UDP"])
	s.Equal(other, pair.Ports["SCTP"])

	groups := map[string]jsonGroup{}
	for _, g := range doc.Verdict.Groups {
		groups[g.ID] = g
	}
	s.probePorts(groups[pair.Source], groups[pair.Destination], tc.open, tc.closed)

	return pair.jsonPair
}

// portRange is one range of a port set in varco's JSON.
type portRange struct {
	From int32 `json:"from"`
	To   int32 `json:"to"`
}

// probePorts connects from every source pod to every destination pod on each TCP port: the open
// ones must connect, the closed ones must time out.
func (s *Suite) probePorts(src, dst jsonGroup, open, closed []int32) {
	s.Require().NotEmpty(src.Pods)
	s.Require().NotEmpty(dst.Pods)
	for _, from := range src.Pods {
		for _, to := range dst.Pods {
			for _, port := range open {
				s.expectConnection(src.Namespace, from.Name, to.IPs[0], jsonPort{port, "TCP"}, true)
			}
			for _, port := range closed {
				s.expectConnection(src.Namespace, from.Name, to.IPs[0], jsonPort{port, "TCP"}, false)
			}
		}
	}
}
