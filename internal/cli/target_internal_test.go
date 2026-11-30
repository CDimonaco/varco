package cli

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/suite"

	"github.com/CDimonaco/varco/pkg/engine"
)

type TargetSuite struct {
	suite.Suite
}

func TestTargetSuite(t *testing.T) {
	t.Parallel()
	suite.Run(t, new(TargetSuite))
}

func (s *TargetSuite) TestKindsAndShortNames() {
	for arg, kind := range map[string]engine.TargetKind{
		"po/x": engine.KindPod, "pod/x": engine.KindPod, "Pod/x": engine.KindPod,
		"deploy/x": engine.KindDeployment, "deployments/x": engine.KindDeployment,
		"sts/x": engine.KindStatefulSet, "statefulset/x": engine.KindStatefulSet,
		"ds/x": engine.KindDaemonSet, "daemonset/x": engine.KindDaemonSet,
		"rs/x": engine.KindReplicaSet, "replicaset/x": engine.KindReplicaSet,
		"job/x": engine.KindJob, "jobs/x": engine.KindJob,
		"svc/x": engine.KindService, "service/x": engine.KindService,
	} {
		t, err := parseTarget(arg)
		s.Require().NoError(err, arg)
		s.Equal(engine.Target{Kind: kind, Name: "x"}, t, arg)
	}
}

func (s *TargetSuite) TestAddresses() {
	for arg, prefix := range map[string]string{
		"ip/10.0.0.1": "10.0.0.1/32", "IP/10.0.0.1": "10.0.0.1/32", "ip/10.0.0.0/8": "10.0.0.0/8",
		"ip/2001:db8::1": "2001:db8::1/128", "ip/2001:db8::/32": "2001:db8::/32",
	} {
		t, err := parseTarget(arg)
		s.Require().NoError(err, arg)
		s.Equal(engine.Target{Kind: engine.KindExternal, CIDR: netip.MustParsePrefix(prefix)}, t, arg)
	}
}

func (s *TargetSuite) TestInvalidTargets() {
	for arg, code := range map[string]errorCode{
		"deploy/": codeUsage, "/x": codeUsage, "x": codeUsage, "ip/notanip": codeUsage,
		"deploy/-A": codeUsage, "deploy/Upper": codeUsage, "configmap/x": codeUnsupportedKind,
	} {
		_, err := parseTarget(arg)
		var cliErr *cliError
		s.Require().ErrorAs(err, &cliErr, arg)
		s.Equal(code, cliErr.code, arg)
		s.Equal(arg, cliErr.target, arg)
	}
}

func (s *TargetSuite) TestDisplayedAddresses() {
	s.Equal("ip/2001:db8::1", describeTarget(engine.Target{Kind: engine.KindExternal,
		CIDR: netip.MustParsePrefix("2001:db8::1/128")}))
	s.Equal("ip/10.0.0.0/8", describeTarget(engine.Target{Kind: engine.KindExternal,
		CIDR: netip.MustParsePrefix("10.0.0.0/8")}))
}
