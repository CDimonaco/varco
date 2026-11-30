package engine

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/suite"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	npav1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"
)

// Each case below follows the field documentation in apis/v1beta1/clusternetworkpolicy_types.go
// of network-policy-api v0.3.1.
type ClusterPolicySuite struct {
	suite.Suite

	snap Snapshot
	app  PodGroup
	db   PodGroup
}

func TestClusterPolicySuite(t *testing.T) {
	t.Parallel()
	suite.Run(t, new(ClusterPolicySuite))
}

func (s *ClusterPolicySuite) SetupTest() {
	s.snap = Snapshot{Namespaces: []corev1.Namespace{
		{Name: "shop", Labels: map[string]string{"tier": "apps"}},
		{Name: "data", Labels: map[string]string{"tier": "data"}},
	}}
	s.app = PodGroup{
		ID: "source:app", Namespace: "shop", Labels: map[string]string{"app": "web"},
		Pods: []PodRef{{Name: "web-1", IPs: []netip.Addr{netip.MustParseAddr("10.0.1.5")}}}, Origin: OriginRunning,
	}
	s.db = PodGroup{
		ID: "destination:db", Namespace: "data", Labels: map[string]string{"app": "db"},
		Ports: []corev1.ContainerPort{{Name: "pg", ContainerPort: 5432}},
		Pods:  []PodRef{{Name: "db-1", IPs: []netip.Addr{netip.MustParseAddr("10.0.2.7")}}}, Origin: OriginRunning,
	}
}

func sel(labels map[string]string) *metav1.LabelSelector {
	return &metav1.LabelSelector{MatchLabels: labels}
}

func pods(ns, pod map[string]string) *npav1beta1.NamespacedPod {
	return &npav1beta1.NamespacedPod{NamespaceSelector: *sel(ns), PodSelector: *sel(pod)}
}

func tcpPort(n int32) npav1beta1.ClusterNetworkPolicyProtocol {
	return npav1beta1.ClusterNetworkPolicyProtocol{
		TCP: &npav1beta1.ClusterNetworkPolicyProtocolTCP{DestinationPort: &npav1beta1.Port{Number: n}},
	}
}

func (s *ClusterPolicySuite) TestSubject() {
	cases := []struct {
		name    string
		subject npav1beta1.ClusterNetworkPolicySubject
		group   PodGroup
		want    outcome
	}{
		{"namespaces selects every pod of the namespace",
			npav1beta1.ClusterNetworkPolicySubject{Namespaces: sel(map[string]string{"tier": "data"})}, s.db, match},
		{"namespaces by the name label", npav1beta1.ClusterNetworkPolicySubject{
			Namespaces: sel(map[string]string{"kubernetes.io/metadata.name": "shop"})}, s.app, match},
		{"namespaces in another namespace",
			npav1beta1.ClusterNetworkPolicySubject{Namespaces: sel(map[string]string{"tier": "data"})}, s.app, noMatch},
		{"pods needs both selectors", npav1beta1.ClusterNetworkPolicySubject{
			Pods: pods(map[string]string{"tier": "data"}, map[string]string{"app": "db"})}, s.db, match},
		{"pods with the wrong pod labels", npav1beta1.ClusterNetworkPolicySubject{
			Pods: pods(map[string]string{"tier": "data"}, map[string]string{"app": "web"})}, s.db, noMatch},
		{"pods with empty selectors select every pod", npav1beta1.ClusterNetworkPolicySubject{
			Pods: pods(nil, nil)}, s.app, match},
		{"an external group is never a subject", npav1beta1.ClusterNetworkPolicySubject{Namespaces: sel(nil)},
			PodGroup{Origin: OriginExternal, CIDR: netip.MustParsePrefix("1.2.3.4/32")}, noMatch},
		{"a subject with no known field is unknown", npav1beta1.ClusterNetworkPolicySubject{}, s.app, unknown},
	}
	for _, c := range cases {
		p := &npav1beta1.ClusterNetworkPolicy{Name: "p"}
		p.Spec.Subject = c.subject
		got, missing := clusterSubjectSelects(s.snap, p, c.group)
		s.Equal(c.want, got, c.name)
		if c.want == unknown {
			s.Equal([]Missing{{Kind: kindClusterNetworkPolicy, Name: "p", Field: "spec.subject"}}, missing, c.name)
		}
	}
}

func (s *ClusterPolicySuite) TestRules() {
	accept := npav1beta1.ClusterNetworkPolicyRuleActionAccept
	deny := npav1beta1.ClusterNetworkPolicyRuleActionDeny
	pass := npav1beta1.ClusterNetworkPolicyRuleActionPass
	tcp := func(n int32) Port { return Port{Number: n, Protocol: corev1.ProtocolTCP} }
	one := 0
	two := 1
	external := PodGroup{ID: "destination:external", Origin: OriginExternal, CIDR: netip.MustParsePrefix("8.8.8.8/32")}
	template := s.db
	template.Pods = []PodRef{{Name: "db"}}
	template.Origin = OriginNotDeployed
	wide := PodGroup{ID: "destination:wide", Origin: OriginExternal, CIDR: netip.MustParsePrefix("8.8.0.0/16")}
	batch := PodGroup{
		ID: "source:batch", Namespace: "jobs", Labels: map[string]string{"app": "batch"}, Origin: OriginRunning,
		Pods: []PodRef{{Name: "batch-1", IPs: []netip.Addr{netip.MustParseAddr("10.0.3.9")}}},
	}
	dualStack := s.db
	dualStack.Pods = []PodRef{{Name: "db-1", IPs: []netip.Addr{
		netip.MustParseAddr("10.0.2.7"), netip.MustParseAddr("fd00::7"),
	}}}

	cases := []struct {
		name       string
		dir        Direction
		action     npav1beta1.ClusterNetworkPolicyRuleAction
		peers      []clusterPeer
		protocols  []npav1beta1.ClusterNetworkPolicyProtocol
		other, dst PodGroup
		port       Port
		want       outcome
		wantAction npav1beta1.ClusterNetworkPolicyRuleAction
		wantPeer   *int
		wantPort   *int
		missing    []Missing
		warns      int
	}{
		{name: "ingress namespaces peer", dir: DirectionIngress, action: deny,
			peers: []clusterPeer{{namespaces: sel(map[string]string{"tier": "apps"})}},
			other: s.app, dst: s.db, port: tcp(5432), want: match, wantAction: deny, wantPeer: &one},
		{name: "ingress pods peer, second peer matches", dir: DirectionIngress, action: accept,
			peers: []clusterPeer{
				{pods: pods(map[string]string{"tier": "apps"}, map[string]string{"app": "api"})},
				{pods: pods(map[string]string{"tier": "apps"}, map[string]string{"app": "web"})},
			},
			other: s.app, dst: s.db, port: tcp(5432), want: match, wantAction: accept, wantPeer: &two},
		{name: "no peer matches", dir: DirectionIngress, action: accept,
			peers: []clusterPeer{{namespaces: sel(map[string]string{"tier": "data"})}},
			other: s.app, dst: s.db, port: tcp(5432), want: noMatch},
		{name: "egress networks match a pod IP", dir: DirectionEgress, action: deny,
			peers: []clusterPeer{{networks: []npav1beta1.CIDR{"192.168.0.0/16", "10.0.2.0/24"}}},
			other: s.db, dst: s.db, port: tcp(5432), want: match, wantAction: deny, wantPeer: &one},
		{name: "egress networks outside the pod IP", dir: DirectionEgress, action: deny,
			peers: []clusterPeer{{networks: []npav1beta1.CIDR{"10.0.3.0/24"}}},
			other: s.db, dst: s.db, port: tcp(5432), want: noMatch},
		{name: "egress networks match an external address", dir: DirectionEgress, action: accept,
			peers: []clusterPeer{{networks: []npav1beta1.CIDR{"8.8.0.0/16"}}},
			other: external, dst: external, port: tcp(53), want: match, wantAction: accept, wantPeer: &one},
		{name: "namespaces never match an external address", dir: DirectionEgress, action: deny,
			peers: []clusterPeer{{namespaces: sel(nil)}, {pods: pods(nil, nil)}},
			other: external, dst: external, port: tcp(53), want: noMatch},
		{name: "networks against a pod without IP", dir: DirectionEgress, action: deny,
			peers: []clusterPeer{{networks: []npav1beta1.CIDR{"10.0.0.0/8"}}},
			other: template, dst: template, port: tcp(5432), want: unknown,
			missing: []Missing{{Kind: kindClusterNetworkPolicy, Name: "p", Field: "spec.egress[0].to[0].networks[0]"}}},
		{name: "networks covering one family of a dual-stack pod", dir: DirectionEgress, action: deny,
			peers: []clusterPeer{{networks: []npav1beta1.CIDR{"10.0.0.0/8"}}},
			other: dualStack, dst: dualStack, port: tcp(5432), want: unknown, warns: 1,
			missing: []Missing{{Kind: kindClusterNetworkPolicy, Name: "p", Field: "spec.egress[0].to[0].networks[0]"}}},
		{name: "nodes cannot be evaluated", dir: DirectionEgress, action: deny,
			peers: []clusterPeer{{nodes: sel(nil)}},
			other: s.db, dst: s.db, port: tcp(5432), want: unknown,
			missing: []Missing{{Kind: kindClusterNetworkPolicy, Name: "p", Field: "spec.egress[0].to[0].nodes"}}},
		{name: "domainNames cannot be evaluated", dir: DirectionEgress, action: accept,
			peers: []clusterPeer{{domainNames: []npav1beta1.DomainName{"example.com"}}},
			other: external, dst: external, port: tcp(443), want: unknown,
			missing: []Missing{{Kind: kindClusterNetworkPolicy, Name: "p", Field: "spec.egress[0].to[0].domainNames"}}},
		{name: "a matching peer wins over an unknown one", dir: DirectionEgress, action: deny,
			peers: []clusterPeer{{nodes: sel(nil)}, {namespaces: sel(nil)}},
			other: s.db, dst: s.db, port: tcp(5432), want: match, wantAction: deny, wantPeer: &two},
		{name: "fail closed: Accept matches nothing", dir: DirectionIngress, action: accept,
			peers: []clusterPeer{{}}, other: s.app, dst: s.db, port: tcp(5432), want: noMatch, warns: 1},
		{name: "fail closed: Deny denies everything", dir: DirectionIngress, action: deny,
			peers:     []clusterPeer{{}},
			protocols: []npav1beta1.ClusterNetworkPolicyProtocol{tcpPort(80)},
			other:     s.app, dst: s.db, port: tcp(5432), want: match, wantAction: deny, warns: 1},
		{
			name:   "fail closed: Pass becomes a deny",
			dir:    DirectionIngress,
			action: pass,
			peers: []clusterPeer{
				{},
			},
			other:      s.app,
			dst:        s.db,
			port:       tcp(5432),
			want:       match,
			wantAction: deny,
			warns:      1,
		},
		{
			name:       "protocol number",
			dir:        DirectionIngress,
			action:     accept,
			peers:      []clusterPeer{{namespaces: sel(nil)}},
			protocols:  []npav1beta1.ClusterNetworkPolicyProtocol{tcpPort(80), tcpPort(5432)},
			other:      s.app,
			dst:        s.db,
			port:       tcp(5432),
			want:       match,
			wantAction: accept,
			wantPeer:   &one,
			wantPort:   &two,
		},
		{name: "protocol range is inclusive", dir: DirectionIngress, action: accept,
			peers: []clusterPeer{{namespaces: sel(nil)}},
			protocols: []npav1beta1.ClusterNetworkPolicyProtocol{{UDP: &npav1beta1.ClusterNetworkPolicyProtocolUDP{
				DestinationPort: &npav1beta1.Port{Range: &npav1beta1.PortRange{Start: 5000, End: 5432}},
			}}},
			other: s.app, dst: s.db, port: Port{Number: 5432, Protocol: corev1.ProtocolUDP},
			want: match, wantAction: accept, wantPeer: &one, wantPort: &one},
		{name: "protocol without destinationPort comes from a newer CRD", dir: DirectionIngress, action: deny,
			peers: []clusterPeer{{namespaces: sel(nil)}},
			protocols: []npav1beta1.ClusterNetworkPolicyProtocol{
				{SCTP: &npav1beta1.ClusterNetworkPolicyProtocolSCTP{}},
			},
			other: s.app, dst: s.db, port: Port{Number: 9003, Protocol: corev1.ProtocolSCTP}, want: unknown,
			missing: []Missing{{Kind: kindClusterNetworkPolicy, Name: "p", Field: "spec.ingress[0].protocols[0]"}}},
		{name: "destinationPort with neither number nor range", dir: DirectionIngress, action: deny,
			peers: []clusterPeer{{namespaces: sel(nil)}},
			protocols: []npav1beta1.ClusterNetworkPolicyProtocol{
				{TCP: &npav1beta1.ClusterNetworkPolicyProtocolTCP{DestinationPort: &npav1beta1.Port{}}},
			},
			other: s.app, dst: s.db, port: tcp(5432), want: unknown,
			missing: []Missing{{Kind: kindClusterNetworkPolicy, Name: "p", Field: "spec.ingress[0].protocols[0]"}}},
		{name: "UDP and SCTP numbers", dir: DirectionIngress, action: accept,
			peers: []clusterPeer{{namespaces: sel(nil)}},
			protocols: []npav1beta1.ClusterNetworkPolicyProtocol{
				{UDP: &npav1beta1.ClusterNetworkPolicyProtocolUDP{DestinationPort: &npav1beta1.Port{Number: 53}}},
				{SCTP: &npav1beta1.ClusterNetworkPolicyProtocolSCTP{DestinationPort: &npav1beta1.Port{Number: 9003}}},
			},
			other: s.app, dst: s.db, port: Port{Number: 9003, Protocol: corev1.ProtocolSCTP},
			want: match, wantAction: accept, wantPeer: &one, wantPort: &two},
		{
			name:       "an unreadable protocol entry does not hide a later match",
			dir:        DirectionIngress,
			action:     accept,
			peers:      []clusterPeer{{namespaces: sel(nil)}},
			protocols:  []npav1beta1.ClusterNetworkPolicyProtocol{{}, tcpPort(5432)},
			other:      s.app,
			dst:        s.db,
			port:       tcp(5432),
			want:       match,
			wantAction: accept,
			wantPeer:   &one,
			wantPort:   &two,
		},
		{
			name:       "a named port miss does not hide a later match",
			dir:        DirectionIngress,
			action:     accept,
			peers:      []clusterPeer{{namespaces: sel(nil)}},
			protocols:  []npav1beta1.ClusterNetworkPolicyProtocol{{DestinationNamedPort: "http"}, tcpPort(5432)},
			other:      s.app,
			dst:        s.db,
			port:       tcp(5432),
			want:       match,
			wantAction: accept,
			wantPeer:   &one,
			wantPort:   &two,
		},
		{name: "the first unreadable protocol entry is named", dir: DirectionIngress, action: deny,
			peers:     []clusterPeer{{namespaces: sel(nil)}},
			protocols: []npav1beta1.ClusterNetworkPolicyProtocol{{}, {}},
			other:     s.app, dst: s.db, port: tcp(5432), want: unknown,
			missing: []Missing{{Kind: kindClusterNetworkPolicy, Name: "p", Field: "spec.ingress[0].protocols[0]"}}},
		{name: "destinationNamedPort on another number", dir: DirectionIngress, action: accept,
			peers:     []clusterPeer{{namespaces: sel(nil)}},
			protocols: []npav1beta1.ClusterNetworkPolicyProtocol{{DestinationNamedPort: "pg"}},
			other:     s.app, dst: s.db, port: tcp(5433), want: noMatch},
		{name: "destinationNamedPort of another protocol", dir: DirectionIngress, action: accept,
			peers:     []clusterPeer{{namespaces: sel(nil)}},
			protocols: []npav1beta1.ClusterNetworkPolicyProtocol{{DestinationNamedPort: "pg"}},
			other:     s.app, dst: s.db, port: Port{Number: 5432, Protocol: corev1.ProtocolUDP}, want: noMatch},
		{name: "fail closed after a matching peer: Accept matches nothing", dir: DirectionIngress, action: accept,
			peers: []clusterPeer{{namespaces: sel(nil)}, {}}, other: s.app, dst: s.db, port: tcp(5432),
			want: noMatch, warns: 1},
		{name: "fail closed after a matching peer: Pass denies", dir: DirectionIngress, action: pass,
			peers: []clusterPeer{{namespaces: sel(nil)}, {}}, other: s.app, dst: s.db, port: tcp(5432),
			want: match, wantAction: deny, warns: 1},
		{name: "two matching peers report the first", dir: DirectionIngress, action: accept,
			peers: []clusterPeer{{namespaces: sel(nil)}, {pods: pods(nil, nil)}}, other: s.app, dst: s.db,
			port: tcp(5432), want: match, wantAction: accept, wantPeer: &one},
		{name: "an external source matches no ingress peer", dir: DirectionIngress, action: deny,
			peers: []clusterPeer{{namespaces: sel(nil)}, {pods: pods(nil, nil)}}, other: external, dst: s.db,
			port: tcp(5432), want: noMatch},
		{name: "egress pods peer against a pod", dir: DirectionEgress, action: deny,
			peers: []clusterPeer{{pods: pods(map[string]string{"tier": "data"}, map[string]string{"app": "db"})}},
			other: s.db, dst: s.db, port: tcp(5432), want: match, wantAction: deny, wantPeer: &one},
		{name: "egress namespaces peer against a pod", dir: DirectionEgress, action: accept,
			peers: []clusterPeer{{namespaces: sel(map[string]string{"tier": "data"})}},
			other: s.db, dst: s.db, port: tcp(5432), want: match, wantAction: accept, wantPeer: &one},
		{name: "unknown namespace labels with a matching pod selector", dir: DirectionIngress, action: deny,
			peers: []clusterPeer{{pods: pods(map[string]string{"tier": "jobs"}, map[string]string{"app": "batch"})}},
			other: batch, dst: s.db, port: tcp(5432), want: unknown,
			missing: []Missing{{Kind: "Namespace", Name: "jobs"}}},
		{name: "unknown namespace labels with a missing pod selector", dir: DirectionIngress, action: deny,
			peers: []clusterPeer{{pods: pods(map[string]string{"tier": "jobs"}, map[string]string{"app": "web"})}},
			other: batch, dst: s.db, port: tcp(5432), want: noMatch},
		{name: "unknown namespace ruled out by its name", dir: DirectionIngress, action: deny,
			peers: []clusterPeer{{namespaces: sel(map[string]string{"kubernetes.io/metadata.name": "shop"})}},
			other: batch, dst: s.db, port: tcp(5432), want: noMatch},
		{
			name:   "invalid selector",
			dir:    DirectionIngress,
			action: deny,
			peers: []clusterPeer{{namespaces: &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
				{Key: "tier", Operator: "Bogus"},
			}}}},
			other: s.app,
			dst:   s.db,
			port:  tcp(5432),
			want:  unknown,
			missing: []Missing{
				{Kind: kindClusterNetworkPolicy, Name: "p", Field: "spec.ingress[0].from[0].namespaces"},
			},
		},
		{name: "unknown peer and unknown protocols are both named", dir: DirectionEgress, action: deny,
			peers:     []clusterPeer{{nodes: sel(nil)}},
			protocols: []npav1beta1.ClusterNetworkPolicyProtocol{{}},
			other:     s.db, dst: s.db, port: tcp(5432), want: unknown,
			missing: []Missing{
				{Kind: kindClusterNetworkPolicy, Name: "p", Field: "spec.egress[0].to[0].nodes"},
				{Kind: kindClusterNetworkPolicy, Name: "p", Field: "spec.egress[0].protocols[0]"},
			}},
		{name: "networks across both families match a dual-stack pod", dir: DirectionEgress, action: deny,
			peers: []clusterPeer{{networks: []npav1beta1.CIDR{"0.0.0.0/0", "::/0"}}},
			other: dualStack, dst: dualStack, port: tcp(5432), want: match, wantAction: deny, wantPeer: &one},
		{name: "networks families split across peers", dir: DirectionEgress, action: deny,
			peers: []clusterPeer{{networks: []npav1beta1.CIDR{"::/0"}}, {networks: []npav1beta1.CIDR{"0.0.0.0/0"}}},
			other: dualStack, dst: dualStack, port: tcp(5432), want: match, wantAction: deny, wantPeer: &two},
		{name: "an IPv6 network against an IPv4 pod", dir: DirectionEgress, action: deny,
			peers: []clusterPeer{{networks: []npav1beta1.CIDR{"::/0"}}},
			other: s.db, dst: s.db, port: tcp(5432), want: noMatch},
		{name: "an invalid network", dir: DirectionEgress, action: deny,
			peers: []clusterPeer{{networks: []npav1beta1.CIDR{"not-a-cidr"}}},
			other: s.db, dst: s.db, port: tcp(5432), want: unknown,
			missing: []Missing{{Kind: kindClusterNetworkPolicy, Name: "p", Field: "spec.egress[0].to[0].networks[0]"}}},
		{name: "a network covering part of an external range", dir: DirectionEgress, action: deny,
			peers: []clusterPeer{{networks: []npav1beta1.CIDR{"8.8.8.0/24"}}},
			other: wide, dst: wide, port: tcp(53), want: unknown, warns: 1,
			missing: []Missing{{Kind: kindClusterNetworkPolicy, Name: "p", Field: "spec.egress[0].to[0].networks[0]"}}},
		{name: "a network outside an external address", dir: DirectionEgress, action: deny,
			peers: []clusterPeer{{networks: []npav1beta1.CIDR{"9.9.0.0/16"}}},
			other: external, dst: external, port: tcp(53), want: noMatch},
		{name: "other protocol does not match", dir: DirectionIngress, action: accept,
			peers:     []clusterPeer{{namespaces: sel(nil)}},
			protocols: []npav1beta1.ClusterNetworkPolicyProtocol{tcpPort(5432)},
			other:     s.app, dst: s.db, port: Port{Number: 5432, Protocol: corev1.ProtocolUDP}, want: noMatch},
		{
			name:       "destinationNamedPort resolves on the destination",
			dir:        DirectionIngress,
			action:     accept,
			peers:      []clusterPeer{{namespaces: sel(nil)}},
			protocols:  []npav1beta1.ClusterNetworkPolicyProtocol{{DestinationNamedPort: "pg"}},
			other:      s.app,
			dst:        s.db,
			port:       tcp(5432),
			want:       match,
			wantAction: accept,
			wantPeer:   &one,
			wantPort:   &one,
		},
		{name: "destinationNamedPort missing on the destination", dir: DirectionIngress, action: accept,
			peers:     []clusterPeer{{namespaces: sel(nil)}},
			protocols: []npav1beta1.ClusterNetworkPolicyProtocol{{DestinationNamedPort: "http"}},
			other:     s.app, dst: s.db, port: tcp(5432), want: noMatch},
		{name: "protocol entry with no known field", dir: DirectionIngress, action: deny,
			peers:     []clusterPeer{{namespaces: sel(nil)}},
			protocols: []npav1beta1.ClusterNetworkPolicyProtocol{{}},
			other:     s.app, dst: s.db, port: tcp(5432), want: unknown,
			missing: []Missing{{Kind: kindClusterNetworkPolicy, Name: "p", Field: "spec.ingress[0].protocols[0]"}}},
	}
	for _, c := range cases {
		p := &npav1beta1.ClusterNetworkPolicy{Name: "p"}
		if c.dir == DirectionIngress {
			var from []npav1beta1.ClusterNetworkPolicyIngressPeer
			for _, peer := range c.peers {
				from = append(
					from,
					npav1beta1.ClusterNetworkPolicyIngressPeer{Namespaces: peer.namespaces, Pods: peer.pods},
				)
			}
			p.Spec.Ingress = []npav1beta1.ClusterNetworkPolicyIngressRule{{
				Action: c.action, From: from, Protocols: c.protocols,
			}}
		} else {
			var to []npav1beta1.ClusterNetworkPolicyEgressPeer
			for _, peer := range c.peers {
				to = append(to, npav1beta1.ClusterNetworkPolicyEgressPeer{
					Namespaces: peer.namespaces, Pods: peer.pods, Nodes: peer.nodes,
					Networks: peer.networks, DomainNames: peer.domainNames,
				})
			}
			p.Spec.Egress = []npav1beta1.ClusterNetworkPolicyEgressRule{{
				Action: c.action, To: to, Protocols: c.protocols,
			}}
		}
		snap := s.snap
		snap.ClusterPolicies = []npav1beta1.ClusterNetworkPolicy{*p}
		snap.selectors = compileSelectors(snap)
		rules := clusterRules(&snap.ClusterPolicies[0], c.dir)
		s.Require().Len(rules, 1, c.name)

		got := matchClusterRule(snap, "p", rules[0], c.other, c.dst, c.port)

		s.Equal(c.want, got.result, c.name)
		s.Equal(c.missing, got.missing, c.name)
		s.Len(got.warnings, c.warns, c.name)
		if c.want == match {
			s.Equal(c.wantAction, got.action, c.name)
			s.Equal(c.wantPeer, got.peer, c.name)
			s.Equal(c.wantPort, got.port, c.name)
		}
	}
}

func (s *ClusterPolicySuite) TestNetworksSplitPodGroups() {
	snap := Snapshot{ClusterPolicies: []npav1beta1.ClusterNetworkPolicy{{Spec: npav1beta1.ClusterNetworkPolicySpec{
		Egress: []npav1beta1.ClusterNetworkPolicyEgressRule{{
			To: []npav1beta1.ClusterNetworkPolicyEgressPeer{{Networks: []npav1beta1.CIDR{"10.0.2.0/24"}}},
		}},
	}}}}

	s.Equal([]netip.Prefix{netip.MustParsePrefix("10.0.2.0/24")}, ipBlockRanges(snap))
}
