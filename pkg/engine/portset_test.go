package engine_test

import (
	"testing"

	"github.com/stretchr/testify/suite"
	corev1 "k8s.io/api/core/v1"

	"github.com/CDimonaco/varco/pkg/engine"
)

type PortSetSuite struct {
	suite.Suite
}

func TestPortSetSuite(t *testing.T) {
	t.Parallel()
	suite.Run(t, new(PortSetSuite))
}

func (s *PortSetSuite) TestEmptyAndAll() {
	var empty engine.PortSet
	s.True(empty.IsEmpty())
	s.False(empty.IsAll())
	s.False(empty.Contains(corev1.ProtocolTCP, 80))

	all := engine.AllPorts()
	s.True(all.IsAll())
	s.False(all.IsEmpty())
	for _, p := range []corev1.Protocol{corev1.ProtocolTCP, corev1.ProtocolUDP, corev1.ProtocolSCTP} {
		s.Equal([]engine.PortRange{{From: 1, To: 65535}}, all.Ranges(p))
	}
}

func (s *PortSetSuite) TestRangeIsClampedToValidPorts() {
	s.Equal(
		[]engine.PortRange{{From: 1, To: 10}},
		engine.PortRangeSet(corev1.ProtocolTCP, 0, 10).Ranges(corev1.ProtocolTCP),
	)
	s.Equal(
		[]engine.PortRange{{From: 65530, To: 65535}},
		engine.PortRangeSet(corev1.ProtocolTCP, 65530, 70000).Ranges(corev1.ProtocolTCP),
	)
	s.True(engine.PortRangeSet(corev1.ProtocolTCP, 10, 9).IsEmpty(), "from after to")
}

func (s *PortSetSuite) TestUnionMergesOverlappingAndAdjacentRanges() {
	set := engine.PortRangeSet(corev1.ProtocolTCP, 80, 80).
		Union(engine.PortRangeSet(corev1.ProtocolTCP, 81, 90)).
		Union(engine.PortRangeSet(corev1.ProtocolTCP, 85, 100)).
		Union(engine.PortRangeSet(corev1.ProtocolTCP, 200, 210))

	s.Equal([]engine.PortRange{{From: 80, To: 100}, {From: 200, To: 210}}, set.Ranges(corev1.ProtocolTCP))
	s.True(set.Contains(corev1.ProtocolTCP, 95))
	s.False(set.Contains(corev1.ProtocolTCP, 150))
}

func (s *PortSetSuite) TestProtocolsAreSeparate() {
	set := engine.PortRangeSet(corev1.ProtocolTCP, 53, 53).Union(engine.PortRangeSet(corev1.ProtocolUDP, 53, 53))

	s.True(set.Contains(corev1.ProtocolTCP, 53))
	s.True(set.Contains(corev1.ProtocolUDP, 53))
	s.False(set.Contains(corev1.ProtocolSCTP, 53))
	s.Empty(set.Ranges(corev1.ProtocolSCTP))
}

func (s *PortSetSuite) TestIntersection() {
	a := engine.PortRangeSet(corev1.ProtocolTCP, 1, 100).Union(engine.PortRangeSet(corev1.ProtocolUDP, 53, 53))
	b := engine.PortRangeSet(corev1.ProtocolTCP, 50, 150).Union(engine.PortRangeSet(corev1.ProtocolTCP, 1, 5))

	got := a.Intersect(b)

	s.Equal([]engine.PortRange{{From: 1, To: 5}, {From: 50, To: 100}}, got.Ranges(corev1.ProtocolTCP))
	s.Empty(got.Ranges(corev1.ProtocolUDP))
	s.True(a.Intersect(engine.AllPorts()).Contains(corev1.ProtocolUDP, 53))
	s.True(a.Intersect(engine.PortSet{}).IsEmpty())
}

func (s *PortSetSuite) TestUnionKeepsAContainingRange() {
	set := engine.PortRangeSet(corev1.ProtocolTCP, 80, 100).Union(engine.PortRangeSet(corev1.ProtocolTCP, 85, 90))

	s.Equal([]engine.PortRange{{From: 80, To: 100}}, set.Ranges(corev1.ProtocolTCP))
}

func (s *PortSetSuite) TestIntersectionOfOneRangeWithSeveral() {
	several := engine.PortRangeSet(corev1.ProtocolTCP, 5, 10).Union(engine.PortRangeSet(corev1.ProtocolTCP, 20, 30))

	got := engine.PortRangeSet(corev1.ProtocolTCP, 1, 100).Intersect(several)

	s.Equal([]engine.PortRange{{From: 5, To: 10}, {From: 20, To: 30}}, got.Ranges(corev1.ProtocolTCP))
}

func (s *PortSetSuite) TestZeroValueSets() {
	var empty engine.PortSet

	s.True(empty.Union(empty).IsEmpty())
	s.True(empty.Intersect(empty).IsEmpty())
	s.True(empty.Union(engine.AllPorts()).IsAll())
}

func (s *PortSetSuite) TestAlmostAllIsNotAll() {
	almost := engine.PortRangeSet(corev1.ProtocolTCP, 1, 65534).
		Union(engine.PortRangeSet(corev1.ProtocolUDP, 1, 65535)).
		Union(engine.PortRangeSet(corev1.ProtocolSCTP, 1, 65535))

	s.False(almost.IsAll())
	s.True(almost.Contains(corev1.ProtocolUDP, 65535))
	s.False(almost.Contains(corev1.ProtocolTCP, 65535))
}

func (s *PortSetSuite) TestEmptyProtocolMeansTCP() {
	// A NetworkPolicyPort without protocol means TCP.
	// https://kubernetes.io/docs/reference/kubernetes-api/policy-resources/network-policy-v1/
	set := engine.PortRangeSet("", 80, 80)

	s.True(set.Contains(corev1.ProtocolTCP, 80))
	s.Empty(set.Ranges(""))
}

func (s *PortSetSuite) TestUnknownProtocolGivesTheEmptySet() {
	s.True(engine.PortRangeSet("ICMP", 1, 1).IsEmpty())
	s.True(engine.AllPorts().Union(engine.PortRangeSet("ICMP", 1, 1)).IsAll())
}

func (s *PortSetSuite) TestUnionDoesNotWriteIntoTheReceiver() {
	// Five ranges leave spare capacity in the receiver's slice, which an append on a shared
	// slice would overwrite.
	s5 := engine.PortSet{}
	for _, p := range []int32{1, 3, 5, 7, 9} {
		s5 = s5.Union(engine.PortRangeSet(corev1.ProtocolTCP, p, p))
	}
	before := s5.Ranges(corev1.ProtocolTCP)

	_ = s5.Union(engine.PortRangeSet(corev1.ProtocolTCP, 2, 2))

	s.Equal(before, s5.Ranges(corev1.ProtocolTCP))
}

func (s *PortSetSuite) TestOperationsDoNotModifyOperands() {
	a := engine.PortRangeSet(corev1.ProtocolTCP, 1, 10)
	_ = a.Union(engine.PortRangeSet(corev1.ProtocolTCP, 11, 20))
	_ = a.Intersect(engine.PortRangeSet(corev1.ProtocolTCP, 5, 5))

	ranges := a.Ranges(corev1.ProtocolTCP)
	ranges[0].To = 999

	s.Equal([]engine.PortRange{{From: 1, To: 10}}, a.Ranges(corev1.ProtocolTCP))
}

func (s *PortSetSuite) TestString() {
	set := engine.PortRangeSet(corev1.ProtocolUDP, 53, 53).
		Union(engine.PortRangeSet(corev1.ProtocolTCP, 9090, 9090)).
		Union(engine.PortRangeSet(corev1.ProtocolTCP, 30000, 30010)).
		Union(engine.PortRangeSet(corev1.ProtocolSCTP, 1, 2))

	s.Equal("9090/TCP, 30000-30010/TCP, 53/UDP, 1-2/SCTP", set.String())
	s.Equal("all ports", engine.AllPorts().String())
	s.Equal("no port", engine.PortSet{}.String())
}

func (s *PortSetSuite) TestSubtract() {
	tcp := func(from, to int32) engine.PortSet { return engine.PortRangeSet(corev1.ProtocolTCP, from, to) }
	udp := func(from, to int32) engine.PortSet { return engine.PortRangeSet(corev1.ProtocolUDP, from, to) }
	cases := []struct {
		name string
		s, o engine.PortSet
		want engine.PortSet
	}{
		{"disjoint", tcp(80, 90), tcp(100, 110), tcp(80, 90)},
		{"overlap at the start", tcp(80, 90), tcp(70, 85), tcp(86, 90)},
		{"overlap at the end", tcp(80, 90), tcp(85, 95), tcp(80, 84)},
		{"hole in the middle", tcp(80, 90), tcp(85, 85), tcp(80, 84).Union(tcp(86, 90))},
		{"nested removes all", tcp(80, 90), tcp(1, 65535), engine.PortSet{}},
		{"touching ranges stay", tcp(80, 90), tcp(91, 100), tcp(80, 90)},
		{"last port", tcp(1, 65535), tcp(1, 65534), tcp(65535, 65535)},
		{"edges of the port space", engine.AllPorts(), tcp(1, 1).Union(tcp(65535, 65535)), tcp(2, 65534).
			Union(udp(1, 65535)).Union(engine.PortRangeSet(corev1.ProtocolSCTP, 1, 65535))},
		{"other protocol untouched", tcp(80, 90).Union(udp(53, 53)), udp(1, 65535), tcp(80, 90)},
		{
			"several holes",
			tcp(1, 100),
			tcp(10, 20).Union(tcp(30, 40)),
			tcp(1, 9).Union(tcp(21, 29)).Union(tcp(41, 100)),
		},
		{"empty minus anything", engine.PortSet{}, tcp(80, 80), engine.PortSet{}},
		{"anything minus empty", tcp(80, 80), engine.PortSet{}, tcp(80, 80)},
		{"all minus all", engine.AllPorts(), engine.AllPorts(), engine.PortSet{}},
	}
	for _, c := range cases {
		got := c.s.Subtract(c.o)
		s.True(c.want.Equal(got), "%s: got %s, want %s", c.name, got, c.want)
		s.True(got.Intersect(c.o).IsEmpty(), "%s: result overlaps the subtracted set", c.name)
		s.True(got.Union(c.s.Intersect(c.o)).Equal(c.s), "%s: result and removed part do not rebuild s", c.name)
	}
}
