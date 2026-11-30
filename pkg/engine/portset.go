package engine

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// Valid port numbers in a NetworkPolicy port entry.
const (
	minPort int32 = 1
	maxPort int32 = 65535
)

// PortRange is an inclusive range of port numbers.
type PortRange struct {
	From int32
	To   int32
}

// PortSet is a set of ports per protocol. The zero value is the empty set.
//
// A PortSet never changes after it is built: [PortSet.Union], [PortSet.Intersect] and
// [PortSet.Subtract] return new sets and leave their operands alone.
type PortSet struct {
	// ranges holds, per protocol, sorted ranges that neither overlap nor touch. A protocol with
	// no ports has no key, so the set is empty exactly when the map is.
	ranges map[corev1.Protocol][]PortRange
}

// protocols returns the protocols a NetworkPolicy port can name.
func protocols() []corev1.Protocol {
	return []corev1.Protocol{corev1.ProtocolTCP, corev1.ProtocolUDP, corev1.ProtocolSCTP}
}

// AllPorts returns the set of every port of every protocol a NetworkPolicy can name: what a
// side that is not isolated allows.
func AllPorts() PortSet {
	all := PortSet{ranges: make(map[corev1.Protocol][]PortRange)}
	for _, p := range protocols() {
		all.ranges[p] = []PortRange{{From: minPort, To: maxPort}}
	}

	return all
}

// PortRangeSet returns the set holding the ports from to to (inclusive) of protocol, clamped to
// 1-65535. It is empty when from is after to.
//
// An empty protocol means TCP, as in a NetworkPolicy port without protocol. A protocol other than
// TCP, UDP or SCTP gives the empty set: no NetworkPolicy can allow it, and a policy that names one
// has to be reported as unsupported by the caller rather than counted here.
func PortRangeSet(protocol corev1.Protocol, from, to int32) PortSet {
	if protocol == "" {
		protocol = corev1.ProtocolTCP
	}
	from, to = max(from, minPort), min(to, maxPort)
	if from > to || !slices.Contains(protocols(), protocol) {
		return PortSet{}
	}

	set := PortSet{ranges: make(map[corev1.Protocol][]PortRange)}
	set.ranges[protocol] = []PortRange{{From: from, To: to}}

	return set
}

// Union returns the ports in s or in o.
func (s PortSet) Union(o PortSet) PortSet {
	// Sets never change once built, so an empty operand can return the other one as it is.
	switch {
	case o.IsEmpty():
		return s
	case s.IsEmpty():
		return o
	}
	out := PortSet{ranges: make(map[corev1.Protocol][]PortRange)}
	for p, rs := range s.ranges {
		out.ranges[p] = slices.Clone(rs)
	}
	for p, rs := range o.ranges {
		out.ranges[p] = merge(append(out.ranges[p], rs...))
	}

	return out.compact()
}

// Intersect returns the ports in both s and o.
func (s PortSet) Intersect(o PortSet) PortSet {
	if s.IsEmpty() || o.IsEmpty() {
		return PortSet{}
	}
	out := PortSet{ranges: make(map[corev1.Protocol][]PortRange)}
	for p, a := range s.ranges {
		b := o.ranges[p]
		// Both lists are sorted and disjoint, so one pass with two cursors finds every overlap:
		// emit the overlap of the current pair, then advance the range that ends first, since it
		// cannot overlap anything later in the other list.
		var both []PortRange
		for i, j := 0, 0; i < len(a) && j < len(b); {
			from, to := max(a[i].From, b[j].From), min(a[i].To, b[j].To)
			if from <= to {
				both = append(both, PortRange{From: from, To: to})
			}
			if a[i].To < b[j].To {
				i++
			} else {
				j++
			}
		}
		out.ranges[p] = both
	}

	return out.compact()
}

// Subtract returns the ports in s and not in o.
func (s PortSet) Subtract(o PortSet) PortSet {
	if s.IsEmpty() || o.IsEmpty() {
		return s
	}

	return s.Intersect(o.complement())
}

// complement returns every port of every protocol that is not in s.
func (s PortSet) complement() PortSet {
	out := PortSet{ranges: make(map[corev1.Protocol][]PortRange)}
	for _, p := range protocols() {
		// The ranges are sorted and never touch, so the gaps between them, plus the space before
		// the first and after the last, are exactly the ports missing from s.
		next := minPort
		var gaps []PortRange
		for _, r := range s.ranges[p] {
			if r.From > next {
				gaps = append(gaps, PortRange{From: next, To: r.From - 1})
			}
			next = r.To + 1
		}
		if next <= maxPort {
			gaps = append(gaps, PortRange{From: next, To: maxPort})
		}
		out.ranges[p] = gaps
	}

	return out.compact()
}

// Contains reports whether port of protocol is in the set.
func (s PortSet) Contains(protocol corev1.Protocol, port int32) bool {
	return slices.ContainsFunc(s.ranges[protocol], func(r PortRange) bool {
		return r.From <= port && port <= r.To
	})
}

// IsEmpty reports whether the set has no port at all.
func (s PortSet) IsEmpty() bool {
	return len(s.ranges) == 0
}

// Equal reports whether s and o hold the same ports.
func (s PortSet) Equal(o PortSet) bool {
	if len(s.ranges) != len(o.ranges) {
		return false
	}
	for p, rs := range s.ranges {
		if !slices.Equal(rs, o.ranges[p]) {
			return false
		}
	}

	return true
}

// IsAll reports whether the set equals [AllPorts].
func (s PortSet) IsAll() bool {
	return s.Equal(AllPorts())
}

// Ranges returns the ranges of protocol in ascending order. The caller may modify the result.
func (s PortSet) Ranges(protocol corev1.Protocol) []PortRange {
	return slices.Clone(s.ranges[protocol])
}

// String lists the set as "8080/TCP, 30000-30010/TCP, 53/UDP": TCP, then UDP, then SCTP, each in
// ascending order. The full set is "all ports" and the empty one "no port".
func (s PortSet) String() string {
	switch {
	case s.IsAll():
		return "all ports"
	case s.IsEmpty():
		return "no port"
	}
	var parts []string
	for _, p := range protocols() {
		for _, r := range s.ranges[p] {
			if r.From == r.To {
				parts = append(parts, fmt.Sprintf("%d/%s", r.From, p))
			} else {
				parts = append(parts, fmt.Sprintf("%d-%d/%s", r.From, r.To, p))
			}
		}
	}

	return strings.Join(parts, ", ")
}

// compact drops protocols left without ports, which keeps [PortSet.IsEmpty] a length check.
func (s PortSet) compact() PortSet {
	for p, rs := range s.ranges {
		if len(rs) == 0 {
			delete(s.ranges, p)
		}
	}
	if len(s.ranges) == 0 {
		return PortSet{}
	}

	return s
}

// merge sorts rs and joins ranges that overlap or touch (80-90 and 91-95 become 80-95).
func merge(rs []PortRange) []PortRange {
	slices.SortFunc(rs, func(a, b PortRange) int { return cmp.Compare(a.From, b.From) })
	var out []PortRange
	for _, r := range rs {
		if n := len(out); n > 0 && r.From <= out[n-1].To+1 {
			out[n-1].To = max(out[n-1].To, r.To)

			continue
		}
		out = append(out, r)
	}

	return out
}
