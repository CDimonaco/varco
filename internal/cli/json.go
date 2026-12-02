package cli

import (
	"encoding/json"
	"fmt"
	"io"

	corev1 "k8s.io/api/core/v1"

	"github.com/CDimonaco/varco/pkg/engine"
)

// formatVersion is the version of the JSON output (docs/verdict.schema.json). A key is
// never removed or renamed without a new version; see docs/json-format.md.
const formatVersion = 1

// The types below are the JSON format, kept apart from the engine types so the format changes
// only on purpose. Lists are always present, empty rather than null.

type jsonDocument struct {
	FormatVersion int          `json:"formatVersion"`
	Context       *jsonContext `json:"context,omitempty"`
	Query         *jsonQuery   `json:"query,omitempty"`
	Verdict       *jsonVerdict `json:"verdict,omitempty"`
	Before        *jsonVerdict `json:"before,omitempty"`
	After         *jsonVerdict `json:"after,omitempty"`
	// Changed is set, possibly empty, exactly when Before and After are.
	Changed *[]jsonPairKey `json:"changed,omitempty"`
	Error   *jsonError     `json:"error,omitempty"`
}

type jsonPairKey struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
}

type jsonContext struct {
	Name    string `json:"name"`
	Cluster string `json:"cluster"`
}

type jsonQuery struct {
	Source      jsonTarget `json:"source"`
	Destination jsonTarget `json:"destination"`
	Port        *jsonPort  `json:"port,omitempty"`
	PodPort     *jsonPort  `json:"podPort,omitempty"`
}

type jsonTarget struct {
	Kind      string `json:"kind,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
	IP        string `json:"ip,omitempty"`
}

type jsonPort struct {
	Number   int32  `json:"number"`
	Protocol string `json:"protocol"`
}

type jsonVerdict struct {
	Result   string         `json:"result"`
	Summary  string         `json:"summary"`
	Groups   []jsonGroup    `json:"groups"`
	Pairs    []jsonPair     `json:"pairs"`
	Excluded []jsonExcluded `json:"excluded"`
	Warnings []string       `json:"warnings"`
}

type jsonGroup struct {
	ID        string            `json:"id"`
	Namespace string            `json:"namespace"`
	Labels    map[string]string `json:"labels"`
	Origin    string            `json:"origin"`
	CIDR      string            `json:"cidr,omitempty"`
	Pods      []jsonPod         `json:"pods"`
}

type jsonPod struct {
	Name string   `json:"name"`
	IPs  []string `json:"ips"`
}

type jsonPair struct {
	Source      string   `json:"source"`
	Destination string   `json:"destination"`
	Result      string   `json:"result"`
	SelfTraffic bool     `json:"selfTraffic"`
	Egress      jsonSide `json:"egress"`
	Ingress     jsonSide `json:"ingress"`
	// Ports is set only for a query without port.
	Ports jsonPortSet `json:"ports,omitzero"`
}

// jsonPortSet lists the allowed ranges per protocol; a protocol missing from it allows nothing,
// so an empty object is the empty set.
type jsonPortSet map[string][]jsonRange

type jsonRange struct {
	From int32 `json:"from"`
	To   int32 `json:"to"`
}

type jsonSide struct {
	Direction string `json:"direction"`
	State     string `json:"state"`
	// Layer and the cluster keys appear only on a side a ClusterNetworkPolicy selects or whose
	// cluster policies could not all be read, so documents of clusters without the API are
	// unchanged.
	Layer            *string          `json:"layer,omitempty"`
	Selecting        []string         `json:"selecting"`
	ClusterSelecting []jsonClusterRef `json:"clusterSelecting,omitempty"`
	Allowing         []jsonRuleRef    `json:"allowing"`
	Denying          []jsonRuleRef    `json:"denying,omitempty"`
	Passed           []jsonRuleRef    `json:"passed,omitempty"`
	Ports            jsonPortSet      `json:"ports,omitzero"`
	Missing          []jsonMissing    `json:"missing"`
	Warnings         []string         `json:"warnings"`
}

type jsonRuleRef struct {
	Layer     string `json:"layer"`
	Policy    string `json:"policy"`
	Direction string `json:"direction"`
	Rule      int    `json:"rule"`
	Action    string `json:"action,omitempty"`
	RuleName  string `json:"ruleName,omitempty"`
	Peer      *int   `json:"peer,omitempty"`
	Port      *int   `json:"port,omitempty"`
}

type jsonClusterRef struct {
	Name  string `json:"name"`
	Layer string `json:"layer"`
}

type jsonMissing struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name,omitempty"`
	Field     string `json:"field,omitempty"`
}

type jsonExcluded struct {
	Pod    string `json:"pod"`
	Reason string `json:"reason"`
}

type jsonError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Target  string `json:"target,omitempty"`
}

// writeJSON prints a verdict as one JSON document.
func writeJSON(w io.Writer, v engine.Verdict) error {
	return encode(w, jsonDocument{
		FormatVersion: formatVersion,
		Context:       toJSONContext(v),
		Query:         toJSONQuery(v),
		Verdict:       toJSONVerdict(v),
	})
}

// writeComparisonJSON prints the verdicts before and after an overlay and the pairs that changed,
// the overlay shape of verdict.schema.json. The query is the after one, as in the text output.
func writeComparisonJSON(w io.Writer, c engine.Comparison) error {
	changed := []jsonPairKey{}
	for _, k := range c.Changed {
		changed = append(changed, jsonPairKey{Source: k.Source, Destination: k.Destination})
	}

	return encode(w, jsonDocument{
		FormatVersion: formatVersion,
		Context:       toJSONContext(c.After),
		Query:         toJSONQuery(c.After),
		Before:        toJSONVerdict(c.Before),
		After:         toJSONVerdict(c.After),
		Changed:       &changed,
	})
}

func toJSONContext(v engine.Verdict) *jsonContext {
	return &jsonContext{Name: v.Context.Name, Cluster: v.Context.Cluster}
}

func toJSONQuery(v engine.Verdict) *jsonQuery {
	q := &jsonQuery{Source: toJSONTarget(v.Query.Source), Destination: toJSONTarget(v.Query.Destination)}
	if v.Query.Port != nil {
		port := toJSONPort(*v.Query.Port)
		q.Port = &port
	}
	if v.PodPort != nil {
		podPort := toJSONPort(*v.PodPort)
		q.PodPort = &podPort
	}

	return q
}

func toJSONVerdict(v engine.Verdict) *jsonVerdict {
	out := &jsonVerdict{
		Result: string(v.Result), Summary: v.Summary,
		Groups: []jsonGroup{}, Pairs: []jsonPair{}, Excluded: []jsonExcluded{}, Warnings: nonNil(v.Warnings),
	}
	for _, g := range v.Groups {
		out.Groups = append(out.Groups, toJSONGroup(g))
	}
	for _, p := range v.Pairs {
		pair := jsonPair{
			Source: p.Source, Destination: p.Destination, Result: string(p.Result), SelfTraffic: p.SelfTraffic,
			Egress: toJSONSide(p.Egress), Ingress: toJSONSide(p.Ingress),
		}
		// Without --port every set is printed, except where it would not be complete: an Unknown
		// side and an Undetermined pair. There {} would read as "nothing allowed".
		if v.Query.Port == nil {
			if p.Result != engine.ResultUndetermined {
				pair.Ports = toJSONPortSet(p.Ports)
			}
			if p.Egress.State != engine.SideUnknown {
				pair.Egress.Ports = toJSONPortSet(p.Egress.Ports)
			}
			if p.Ingress.State != engine.SideUnknown {
				pair.Ingress.Ports = toJSONPortSet(p.Ingress.Ports)
			}
		}
		out.Pairs = append(out.Pairs, pair)
	}
	for _, e := range v.Excluded {
		out.Excluded = append(out.Excluded, jsonExcluded{Pod: e.Pod, Reason: string(e.Reason)})
	}

	return out
}

// report prints an error: always as one line on stderr, and with -o json also as an error
// document on stdout, so a caller reading stdout always gets one JSON document.
func report(e *cliError, output string, stdout, stderr io.Writer) {
	_, _ = fmt.Fprintln(stderr, "error:", e.message)
	if output == outputJSON && !e.stderrOnly {
		_ = encode(stdout, jsonDocument{
			FormatVersion: formatVersion,
			Error:         &jsonError{Code: string(e.code), Message: e.message, Target: e.target},
		})
	}
}

func encode(w io.Writer, doc jsonDocument) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return fmt.Errorf("encode JSON: %w", err)
	}

	return nil
}

func toJSONTarget(t engine.Target) jsonTarget {
	if t.Kind == engine.KindExternal {
		return jsonTarget{IP: t.CIDR.String()}
	}

	return jsonTarget{Kind: string(t.Kind), Namespace: t.Namespace, Name: t.Name}
}

func toJSONPort(p engine.Port) jsonPort {
	return jsonPort{Number: p.Number, Protocol: string(p.Protocol)}
}

// toJSONPortSet lists a set per protocol. It is never nil, so an empty set prints as {} and is
// told apart from a query with a port, where the field is left out.
func toJSONPortSet(set engine.PortSet) jsonPortSet {
	out := jsonPortSet{}
	for _, protocol := range []corev1.Protocol{corev1.ProtocolTCP, corev1.ProtocolUDP, corev1.ProtocolSCTP} {
		for _, r := range set.Ranges(protocol) {
			out[string(protocol)] = append(out[string(protocol)], jsonRange{From: r.From, To: r.To})
		}
	}

	return out
}

func toJSONGroup(g engine.PodGroup) jsonGroup {
	out := jsonGroup{ID: g.ID, Namespace: g.Namespace, Labels: g.Labels, Origin: string(g.Origin), Pods: []jsonPod{}}
	if out.Labels == nil {
		out.Labels = map[string]string{}
	}
	if g.Origin == engine.OriginExternal {
		out.CIDR = g.CIDR.String()
	}
	for _, p := range g.Pods {
		ips := make([]string, 0, len(p.IPs))
		for _, ip := range p.IPs {
			ips = append(ips, ip.String())
		}
		out.Pods = append(out.Pods, jsonPod{Name: p.Name, IPs: ips})
	}

	return out
}

func toJSONSide(s engine.SideVerdict) jsonSide {
	out := jsonSide{
		Direction: string(s.Direction),
		State:     string(s.State),
		Selecting: nonNil(
			s.Selecting,
		),
		Allowing: []jsonRuleRef{},
		Missing:  []jsonMissing{},
		Warnings: nonNil(s.Warnings),
	}
	out.Allowing = append(out.Allowing, toJSONRules(s.Allowing)...)
	out.Denying = toJSONRules(s.Denying)
	out.Passed = toJSONRules(s.Passed)
	clusterAware := len(s.ClusterSelecting) > 0
	for _, c := range s.ClusterSelecting {
		out.ClusterSelecting = append(out.ClusterSelecting, jsonClusterRef{Name: c.Name, Layer: string(c.Layer)})
	}
	for _, m := range s.Missing {
		out.Missing = append(
			out.Missing,
			jsonMissing{Namespace: m.Namespace, Kind: m.Kind, Name: m.Name, Field: m.Field},
		)
		clusterAware = clusterAware || m.Kind == kindClusterNetworkPolicy || m.Kind == kindAdminNetworkPolicy ||
			m.Kind == kindBaselineAdminNetworkPolicy
	}
	if clusterAware {
		layer := string(s.Layer)
		out.Layer = &layer
	}

	return out
}

func toJSONRules(refs []engine.RuleRef) []jsonRuleRef {
	var out []jsonRuleRef
	for _, r := range refs {
		out = append(out, jsonRuleRef{
			Layer: string(r.Layer), Policy: r.Policy, Direction: string(r.Direction), Rule: r.Rule,
			Action: string(r.Action), RuleName: r.RuleName, Peer: r.Peer, Port: r.Port,
		})
	}

	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}

	return s
}
