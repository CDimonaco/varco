// Package kubetest provides a fake kubectl for tests: a runner that answers the commands varco
// issues from objects held in memory, the same way kubectl prints them.
package kubetest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// Cluster is the fake cluster behind the runner. Objects are grouped by kubectl resource name
// ("pods", "networkpolicies", "deployments", ...) and namespace; cluster-scoped objects such as
// namespaces use the empty namespace. A version-qualified resource of the policy.networking.k8s.io
// group, such as "clusternetworkpolicies.v1beta1.policy.networking.k8s.io", is served only when it
// has an entry in Objects, as on a cluster where the Network Policy API is installed. Each object
// is anything encoding/json can marshal, so a test can also give raw JSON to simulate fields the
// typed structs do not know.
type Cluster struct {
	Context   string
	Cluster   string
	Namespace string
	Objects   map[string]map[string][]any
	// Forbidden holds "resource namespace" pairs whose reads fail as forbidden, for example
	// "networkpolicies shop" or "namespaces " for a cluster-scoped read.
	Forbidden []string
	// Fail makes every command fail with this stderr, like kubectl without a cluster.
	Fail string

	mu    sync.Mutex
	calls [][]string
}

// Calls returns every argument list the runner received, in a stable order.
func (c *Cluster) Calls() [][]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	calls := slices.Clone(c.calls)
	slices.SortFunc(
		calls,
		func(a, b []string) int { return strings.Compare(strings.Join(a, " "), strings.Join(b, " ")) },
	)

	return calls
}

// Run answers one kubectl invocation. Its signature matches kube.Runner.
func (c *Cluster) Run(_ context.Context, args []string) ([]byte, []byte, error) {
	c.mu.Lock()
	c.calls = append(c.calls, slices.Clone(args))
	c.mu.Unlock()

	if c.Fail != "" {
		return nil, []byte(c.Fail), errors.New("exit status 1")
	}

	verb, rest := command(args)
	switch verb {
	case "config":
		return c.config()
	case "get":
		return c.get(rest)
	default:
		return nil, []byte("error: unknown command " + verb), errors.New("exit status 1")
	}
}

// command skips the global flags in front of the verb and returns the verb and what follows.
// Flags varco passes are --flag=value or --flag value; values never equal a verb.
func command(args []string) (string, []string) {
	for i, a := range args {
		if a == "get" || a == "config" {
			return a, args[i+1:]
		}
	}

	return "", nil
}

func (c *Cluster) config() ([]byte, []byte, error) {
	out, err := json.Marshal(map[string]any{
		"current-context": c.Context,
		"contexts": []any{map[string]any{
			"name": c.Context, "context": map[string]any{"cluster": c.Cluster, "namespace": c.Namespace},
		}},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("marshal config: %w", err)
	}

	return out, nil, nil
}

// get handles "get <resource> [name] [-n ns] -o json".
func (c *Cluster) get(args []string) ([]byte, []byte, error) {
	var positional []string
	namespace := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-n", "--namespace":
			namespace = args[i+1]
			i++
		case "-o":
			i++
		default:
			positional = append(positional, args[i])
		}
	}
	resource := positional[0]

	if slices.Contains(c.Forbidden, resource+" "+namespace) {
		return nil, []byte(fmt.Sprintf(
			"Error from server (Forbidden): %s is forbidden: User \"tester\" cannot get resource %q in the namespace %q",
			resource,
			resource,
			namespace,
		)), errors.New("exit status 1")
	}

	byNamespace, served := c.Objects[resource]
	if !served && strings.HasSuffix(resource, ".policy.networking.k8s.io") {
		return nil, []byte(fmt.Sprintf("error: the server doesn't have a resource type %q", resource)),
			errors.New("exit status 1")
	}
	objects := byNamespace[namespace]
	if len(positional) == 1 {
		return marshal(map[string]any{"kind": "List", "apiVersion": "v1", "items": orEmpty(objects)})
	}

	name := positional[1]
	for _, obj := range objects {
		if objectName(obj) == name {
			return marshal(obj)
		}
	}

	return nil, []byte(fmt.Sprintf("Error from server (NotFound): %s %q not found", resource, name)),
		errors.New("exit status 1")
}

func marshal(v any) ([]byte, []byte, error) {
	out, err := json.Marshal(v)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal: %w", err)
	}

	return out, nil, nil
}

func orEmpty(objects []any) []any {
	if objects == nil {
		return []any{}
	}

	return objects
}

// objectName reads metadata.name from any object by round-tripping it through JSON.
func objectName(obj any) string {
	raw, err := json.Marshal(obj)
	if err != nil {
		return ""
	}
	var meta struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
	}
	if json.Unmarshal(raw, &meta) != nil {
		return ""
	}

	return meta.Metadata.Name
}
