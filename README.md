<p align="center">
  <img src="docs/logo.svg" alt="varco" width="240">
</p>

<p align="center">
  <a href="https://github.com/CDimonaco/varco/actions/workflows/ci.yml"><img src="https://github.com/CDimonaco/varco/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://pkg.go.dev/github.com/CDimonaco/varco/pkg/engine"><img src="https://pkg.go.dev/badge/github.com/CDimonaco/varco/pkg/engine.svg" alt="Go Reference"></a>
  <img src="https://img.shields.io/badge/go-1.27-00ADD8?logo=go&logoColor=white" alt="Go 1.27">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue.svg" alt="License: Apache 2.0"></a>
</p>

varco answers one question about a Kubernetes cluster: can this workload open a connection to that one, given the NetworkPolicies that are declared? It runs as a kubectl plugin, reads the cluster through kubectl, and explains the answer from both ends: what the source's egress policies say, what the destination's ingress policies say, and which policy and rule decided each side.

It can also answer before you change anything. Give it the manifests you are about to apply and it shows the verdict before and after, without sending them to the cluster.

![varco in a terminal: a reachable question, a what-if with -f, the list of reachable ports, the JSON summary](docs/demo.gif)

*Varco* is Italian for an opening in a wall, a way through.

## Contents

- [Why](#why)
- [Install](#install)
- [Quick start](#quick-start)
- [Reading the answer](#reading-the-answer)
- [Asking questions](#asking-questions)
- [Flags](#flags)
- [Exit codes](#exit-codes)
- [JSON output](#json-output)
- [Permissions](#permissions)
- [How varco evaluates policies](#how-varco-evaluates-policies)
- [Limitations](#limitations)
- [Using the engine from Go](#using-the-engine-from-go)
- [Development](#development)
- [License](#license)

## Why

NetworkPolicies are easy to write and hard to read back. A connection goes through only if the source is allowed to send it and the destination is allowed to receive it, each side decided by the policies of its own namespace, and policies only ever add allowances. Most mistakes come from looking at one side: you open ingress on the backend and forget that the frontend's namespace has a default-deny egress policy, or the other way round.

varco does that reading for you and shows its work. Every verdict lists both sides, whether each side is isolated, the policies that select it, and the rule that allows the traffic or the fact that none does. When it cannot know the answer, because a read was forbidden or a policy uses a field it does not understand, it says so instead of guessing.

It reports what the policies declare. Whether packets are really dropped depends on the network plugin running in the cluster, and every answer carries a note saying so.

## Install

varco needs `kubectl` on the `PATH` and Go 1.27 or later to build.

```sh
go install github.com/CDimonaco/varco/cmd/kubectl-varco@latest
```

Or from a checkout:

```sh
git clone https://github.com/CDimonaco/varco
cd varco
make build                      # writes bin/kubectl-varco
install bin/kubectl-varco /usr/local/bin/
```

kubectl runs any executable named `kubectl-varco` on the `PATH` as `kubectl varco`. You can also call `kubectl-varco` directly; help and usage text adapt to how it was started.

## Quick start

```sh
# Can the frontend reach the backend Service on port 80?
kubectl varco can-reach deploy/frontend svc/backend -n shop --port 80

# Which ports can it reach at all?
kubectl varco can-reach deploy/frontend deploy/backend -n shop

# What would this policy change? Nothing is applied.
kubectl varco can-reach deploy/frontend svc/backend -n shop --port 80 -f new-policy.yaml

# The same answer for a script
kubectl varco can-reach deploy/frontend svc/backend -n shop --port 80 -o json
```

## Reading the answer

```console
$ kubectl varco can-reach pod/client svc/backend -n web --to-namespace shop --port 80
Context: kind-demo (cluster kind-demo)
Query: web/pod/client -> shop/service/backend on 80/TCP (service), 8080/TCP on the pods

Result: NOT REACHABLE
client cannot reach backend on 80/TCP: ingress blocked by shop/backend-allow-9090-only

[1] web/client [app=client] -> shop/backend-7b85d7fdb6-lt24v [app=backend,pod-template-hash=7b85d7fdb6]
    NOT REACHABLE
    egress:   not isolated
    ingress:  blocked: no rule of shop/backend-allow-9090-only allows 8080/TCP from web/client [app=client]

Excluded: none
Note: verdicts reflect declared NetworkPolicies; enforcement depends on the cluster network plugin
```

From the top:

- `Context` is the kubectl context and cluster the answer was computed from. It is always printed, so a pasted answer says which cluster it is about.
- `Query` repeats the question. When the destination is a Service, the Service port is translated to the port on the pods (here 80 to 8080), because that is the port policies are matched against.
- `Result` is the overall verdict, followed by a one-line summary that names the side and the policy that decided it.
- Each numbered block is one pair of pod groups. Pods that carry the same labels and container ports get the same verdict, so varco groups them and evaluates each group once. A Deployment usually forms one group; a rollout in progress or a StatefulSet can form several.
- `egress` is the source side, `ingress` the destination side. Each one is in one of these states:

| State | Meaning |
|-------|---------|
| not isolated | no policy selects these pods for this direction, so everything is allowed |
| allowed by ... | at least one rule of a policy that selects them allows the connection; the rule is named as `policy ingress[0].from[1].ports[0]` |
| blocked | policies select these pods and none of their rules allows the connection |
| undetermined | a read was forbidden or a policy uses a field varco cannot evaluate; the lines below say what was missing |
| outside the cluster | the side is an `ip/` address, which no NetworkPolicy governs |

- `Excluded` lists pods that NetworkPolicies do not apply to: pods on the host network, pods without an IP yet, pods that have finished.
- `Warning` lines appear when the answer depends on something the policies do not settle, for example an `ipBlock` matching a pod IP.
- `Note` is the reminder that enforcement is up to the network plugin.

When some destination pods are reachable and others are not, the result is `PARTIAL` and the summary counts them, for example "frontend can reach 3 of 5 destination pods of backend on 8080/TCP".

## Asking questions

```
kubectl varco can-reach <source> <destination> [flags]
```

### Sources and destinations

| Form | Short form | Notes |
|------|------------|-------|
| `pod/NAME` | `po/NAME` | |
| `deployment/NAME` | `deploy/NAME` | its current pods, found through its selector |
| `statefulset/NAME` | `sts/NAME` | |
| `daemonset/NAME` | `ds/NAME` | |
| `replicaset/NAME` | `rs/NAME` | |
| `job/NAME` | | |
| `service/NAME` | `svc/NAME` | destination only; resolves to the pods its selector picks |
| `ip/ADDRESS` or `ip/CIDR` | | an address outside the cluster, IPv4 or IPv6 |

A workload with no running pods, scaled to zero for instance, is evaluated on a pod built from its template and marked `(not deployed)`.

`-n` sets the source namespace and defaults to the namespace of the current context. `--to-namespace` sets the destination namespace and defaults to `-n`. There is no `--all-namespaces`: a question about two endpoints has no meaning across every namespace.

With an `ip/` destination only the source's egress is evaluated; with an `ip/` source only the destination's ingress. Both sides as addresses is an error.

### One port

`--port` takes a number and optionally a protocol: `8080`, `8080/TCP`, `53/UDP`, `9000/SCTP`. TCP is the default.

```sh
kubectl varco can-reach deploy/frontend deploy/backend -n shop --port 8080
kubectl varco can-reach deploy/app ip/10.0.53.10 -n shop --port 53/UDP
```

For a Service destination the port is a port of the Service. varco translates it to the target port on each group of pods, named target ports included, and prints the translation. A Service destination always needs `--port`, since without a Service port there is nothing to translate.

### Every port

Without `--port`, varco lists the ports both sides allow.

```console
$ kubectl varco can-reach deploy/frontend deploy/backend -n shop
Context: kind-demo (cluster kind-demo)
Query: shop/deployment/frontend -> shop/deployment/backend on any port

Result: REACHABLE
frontend can reach backend on 9090/TCP

[1] shop/frontend-758c5677b9-tc6j4 [app=frontend,pod-template-hash=758c5677b9] -> shop/backend-7b85d7fdb6-lt24v [app=backend,pod-template-hash=7b85d7fdb6]
    Reachable on: 9090/TCP
    Blocked: every other port and protocol
    egress:   not isolated
    ingress:  allowed by shop/backend-allow-9090-only ingress[0] on 9090/TCP
              selected by shop/backend-allow-9090-only

Excluded: none
Note: verdicts reflect declared NetworkPolicies; enforcement depends on the cluster network plugin
```

Ranges stay ranges (`30000-30010/TCP`), and a pair with no restriction at all reads `Reachable on: all ports`. If each side allows something but nothing in common, the pair is not reachable and the summary says that egress and ingress allow no port in common.

### What if

`-f` adds unapplied manifests on top of what the cluster has, `--without-policy NAMESPACE/NAME` leaves a NetworkPolicy out, and `--without-cluster-policy NAME` leaves a ClusterNetworkPolicy out. All three can be repeated and combined. varco then answers twice, on the cluster as it is and with the changes, and lists the pairs whose result or ports changed. The exit code follows the second answer.

```console
$ kubectl varco can-reach deploy/frontend svc/backend -n shop --port 80 --without-policy shop/backend-allow-9090-only
...
Before
Result: NOT REACHABLE
...
After
Result: REACHABLE
...
Changed: shop/frontend-758c5677b9-tc6j4 [...] -> shop/backend-7b85d7fdb6-lt24v [...]
```

The manifests are decoded locally and never sent to the cluster. The rules:

- `-f` takes files and directories. A directory is read like `kubectl apply -f` does: not recursively, the files ending in `.yaml`, `.yml` or `.json`. Multi-document YAML, JSON and `List` documents all work.
- varco reads Namespaces, NetworkPolicies, ClusterNetworkPolicies (`policy.networking.k8s.io/v1beta1` or `v1alpha2`), Services, Pods, Deployments, StatefulSets, DaemonSets, ReplicaSets and Jobs. Anything else is an error, as are a misspelled field outside a policy's spec, an object without a name and a key given twice, so a typo cannot quietly change the answer. Inside a policy's spec, an unknown field or a value the API server would refuse, such as a ClusterNetworkPolicy action other than `Accept`, `Deny` or `Pass`, makes the answers that policy takes part in undetermined.
- An object replaces the cluster object with the same kind, namespace and name, and is added otherwise. If the same object appears twice in your manifests, the later one wins.
- A ClusterNetworkPolicy is cluster-scoped: its name alone identifies it, and a namespace in the manifest is ignored. A field this release does not know in its spec keeps the policy and makes the answers it takes part in undetermined, as for the cluster's.
- An object without a namespace goes to the `-n` namespace, or to the context's namespace without `-n`, as `kubectl apply -n` would put it.
- A workload in the manifests is evaluated on one pod built from its new template. If it already runs in the cluster it is marked `(after rollout)` and replaces its running pods, also behind any Service that selects them. If it does not exist yet it is marked `(not deployed)`, and the "before" answer evaluates its template against today's policies.
- A Namespace in the manifests brings its labels, including the automatic `kubernetes.io/metadata.name`.
- `--without-policy` must name a policy in the source or destination namespace; a policy elsewhere cannot select either side.
- `--without-cluster-policy NAME` takes a name alone. A ClusterNetworkPolicy is cluster-scoped and has no namespace, so the `NAMESPACE/NAME` of `--without-policy` cannot name one. A NAME that is in neither the cluster nor the manifests is an error. When varco cannot list the cluster's ClusterNetworkPolicies, it cannot tell whether the NAME exists, and the answer is undetermined instead.

### Contexts and identities

varco uses the current kubectl context. kubectl's connection and identity flags are accepted and passed through unchanged, so any authentication kubectl supports works: `--kubeconfig`, `--context`, `--cluster`, `--user`, `-s/--server`, `--token`, `--username`, `--password`, `--as`, `--as-group`, `--as-uid`, `--as-user-extra`, `--certificate-authority`, `--client-certificate`, `--client-key`, `--insecure-skip-tls-verify`, `--tls-server-name`, `--proxy-url`, `--request-timeout`, `--disable-compression`, `--cache-dir`, `--kuberc`.

## Flags

| Flag | Default | Meaning |
|------|---------|---------|
| `-n, --namespace` | context namespace, else `default` | source namespace |
| `--to-namespace` | value of `-n` | destination namespace |
| `--port` | none | `PORT[/PROTOCOL]`; without it, varco lists the reachable ports; required for a Service destination |
| `-f, --filename` | none | manifest file or directory to evaluate on top of the cluster, repeatable |
| `--without-policy` | none | `NAMESPACE/NAME` of a policy to leave out, repeatable |
| `--without-cluster-policy` | none | `NAME` of a ClusterNetworkPolicy to leave out, repeatable |
| `-o, --output` | `text` | `text` or `json` |
| `-h, --help` | | usage |

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | reachable |
| 1 | not reachable, or reachable from only some pods |
| 2 | the question could not be asked: bad arguments, a target that does not exist, a bad manifest, kubectl failing |
| 3 | undetermined: something the answer depends on could not be read or evaluated |

With `-f`, `--without-policy` or `--without-cluster-policy` the code follows the after answer. varco never prompts, never pages and never prints colors, so it behaves the same in a terminal, a pipe or CI.

## JSON output

`-o json` prints exactly one JSON document on standard output: a verdict, the before and after verdicts with `-f`, or an error. Standard error gets one `error:` line when something goes wrong and nothing otherwise. The same input always gives byte-identical output.

```console
$ kubectl varco can-reach deploy/frontend svc/backend -n shop --port 80 -o json | jq -r .verdict.summary
frontend cannot reach backend on 80/TCP: ingress blocked by shop/backend-allow-9090-only
```

Abridged:

```json
{
  "formatVersion": 1,
  "context": { "name": "kind-demo", "cluster": "kind-demo" },
  "query": {
    "source": { "kind": "Deployment", "namespace": "shop", "name": "frontend" },
    "destination": { "kind": "Service", "namespace": "shop", "name": "backend" },
    "port": { "number": 80, "protocol": "TCP" },
    "podPort": { "number": 8080, "protocol": "TCP" }
  },
  "verdict": {
    "result": "NotReachable",
    "summary": "frontend cannot reach backend on 80/TCP: ingress blocked by shop/backend-allow-9090-only",
    "pairs": [
      {
        "source": "source:shop/frontend-758c5677b9-tc6j4",
        "destination": "destination:shop/backend-7b85d7fdb6-lt24v",
        "result": "NotReachable",
        "ingress": { "state": "Blocked", "selecting": ["shop/backend-allow-9090-only"] }
      }
    ]
  }
}
```

Errors that exit with 2 also print a document, so a script reading standard output always gets JSON:

```json
{
  "formatVersion": 1,
  "error": { "code": "TargetNotFound", "message": "shop/deployment/nope not found", "target": "shop/deployment/nope" }
}
```

The text output is for people and its wording may change; the JSON format is versioned, and a key is never removed or renamed without a new `formatVersion`. Every field is described in [docs/json-format.md](docs/json-format.md), and the JSON Schema is [docs/verdict.schema.json](docs/verdict.schema.json).

## Permissions

varco only reads. In the two namespaces of the question it reads pods, NetworkPolicies, Services and the workload kinds above, plus the two Namespace objects for their labels; policies in other namespaces are not read because they cannot select either side. Outside those namespaces it lists only the cluster-scoped policies of the Network Policy API (`policy.networking.k8s.io`): ClusterNetworkPolicies, and the AdminNetworkPolicies and BaselineAdminNetworkPolicies of the earlier API, to report that they are there. On a cluster without that API these reads find nothing and change nothing. It never creates, updates or deletes anything.

A role that covers every question:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: varco-reader
rules:
  - apiGroups: [""]
    resources: [pods, services, namespaces]
    verbs: [get, list]
  - apiGroups: [networking.k8s.io]
    resources: [networkpolicies]
    verbs: [get, list]
  - apiGroups: [apps]
    resources: [deployments, statefulsets, daemonsets, replicasets]
    verbs: [get, list]
  - apiGroups: [batch]
    resources: [jobs]
    verbs: [get, list]
  - apiGroups: [policy.networking.k8s.io]
    resources: [clusternetworkpolicies, adminnetworkpolicies, baselineadminnetworkpolicies]
    verbs: [list]
```

Bound with a ClusterRoleBinding it works for any pair of namespaces. Bound with RoleBindings it works in those namespaces only: varco cannot read the Namespace objects, whose `kubernetes.io/metadata.name` label is still known since it is derived from the name, and it cannot list the cluster-scoped policies, so on a cluster with the Network Policy API every answer is undetermined.

A forbidden read does not make varco fail. The side that needed it becomes undetermined, the answer exits with 3, and the output names what could not be read. If you can read the destination namespace but not the source's, a source described in a `-f` manifest still gets an undetermined answer that names the source namespace, rather than an error.

## How varco evaluates policies

The rules follow the [NetworkPolicy documentation](https://kubernetes.io/docs/concepts/services-networking/network-policies/) and the `networking.k8s.io/v1` API reference. The engine is tested against the cases of the upstream conformance suite, and the end-to-end suite compares varco's verdicts with real connections between pods on a kind cluster, where kube-network-policies, the reference implementation, enforces them.

- A pod is isolated for ingress when a policy in its namespace selects it and lists `Ingress` in its policy types; the same for egress. A policy without `policyTypes` always counts for ingress, and for egress only if it has egress rules.
- A side that is not isolated allows everything. An isolated side allows a connection when at least one rule of a policy that selects it does. There are no deny rules.
- A connection needs both sides: the source's egress and the destination's ingress. A side known to be blocked decides the answer even when the other side is undetermined.
- A peer with only `podSelector` matches pods in the policy's namespace, with only `namespaceSelector` every pod in the matching namespaces, with both the pods matching both. Empty selectors match everything. `matchLabels` and `matchExpressions` are evaluated by the same code the API server uses.
- `ipBlock` matches addresses inside its CIDR and outside its `except` ranges. Upstream leaves it to the network plugin whether `ipBlock` applies to pod IPs; varco counts the match and warns that the answer depends on the plugin. An external range only partly covered by an `ipBlock` is undetermined.
- Ports match by number and protocol, `endPort` makes a range, and named ports are looked up on the destination pods, per group.
- A pod can always reach itself. varco says so and warns that only traffic over localhost is guaranteed; traffic to the pod's own IP is left to the plugin.
- Only new connections are evaluated. Reply traffic is not.

## Limitations

- Only `networking.k8s.io/v1` NetworkPolicy is evaluated. Cluster-wide policies from the Network Policy API (`ClusterNetworkPolicy`) and plugin-specific ones such as Cilium's are not read yet, so in a cluster that uses them varco's answer covers only part of the picture.
- A Service without a selector is undetermined: its endpoints are managed by hand and varco does not read them.
- A NetworkPolicy field added by a newer Kubernetes release than varco knows makes the sides that policy selects undetermined. varco notices such fields and never drops them silently.
- varco does not tell you what traffic actually flows. It reads the policies; the network plugin enforces them.

## Using the engine from Go

The evaluation lives in a pure library, [`github.com/CDimonaco/varco/pkg/engine`](https://pkg.go.dev/github.com/CDimonaco/varco/pkg/engine): Kubernetes objects in, verdicts out, no I/O, no clock, no global state. Build an `engine.Snapshot` from objects you already have, from client-go, a test or a file, and ask:

```go
snap := engine.Snapshot{
	Namespaces: []corev1.Namespace{{Name: "shop"}},
	Pods:       []corev1.Pod{frontendPod, backendPod},
	Policies:   []networkingv1.NetworkPolicy{denyAllIngress},
}

verdict, err := engine.Evaluate(snap, engine.Query{
	Source:      engine.Target{Kind: engine.KindPod, Namespace: "shop", Name: "frontend"},
	Destination: engine.Target{Kind: engine.KindPod, Namespace: "shop", Name: "backend"},
	Port:        &engine.Port{Number: 8080, Protocol: corev1.ProtocolTCP},
})
if err != nil {
	return err
}
fmt.Println(verdict.Summary)
// frontend cannot reach backend on 8080/TCP: ingress blocked by shop/default-deny
```

`engine.ApplyOverlay` and `engine.Compare` do the what-if: apply unapplied objects to a snapshot, evaluate both, and diff the verdicts. The package documentation has runnable examples. The types carry no JSON tags; the kubectl plugin defines its own versioned format.

## Development

Tool versions are pinned in `.tool-versions`; with [asdf](https://asdf-vm.com), `asdf install` gets them all. Every task is a make target, and CI runs the same ones.

```sh
make build        # bin/kubectl-varco
make test         # unit and golden tests, no cluster needed
make lint         # golangci-lint, gosec included
make fmt-check    # formatting (make fmt fixes it)
make tidy-check   # go.mod and go.sum are tidy
make deps-check   # client-go is not linked into the binary
make vuln         # govulncheck
make zizmor       # GitHub Actions workflow checks
make e2e          # creates a kind cluster, runs the suite against real traffic, deletes the cluster
```

`make e2e` needs Docker. `VARCO_E2E_KEEP=1 make e2e` keeps the cluster for debugging; delete it afterwards with `kind delete cluster --name varco-e2e`.

| Path | Content |
|------|---------|
| `cmd/kubectl-varco/` | the binary, wiring only |
| `pkg/engine/` | the evaluation library |
| `internal/kube/` | everything that runs kubectl or reads manifest files |
| `internal/cli/` | flags, text and JSON output, exit codes |
| `e2e/` | the end-to-end suite on kind |
| `docs/` | the command reference, the JSON format and its schema |

[AGENTS.md](AGENTS.md) describes how to work in the repository, for people and coding agents alike: the principles the code follows, the commands, and how changes are tested and reviewed. [docs/cli.md](docs/cli.md) is the full reference of the command, and [docs/json-format.md](docs/json-format.md) of its JSON output.

## License

varco is licensed under the [Apache License 2.0](LICENSE).
