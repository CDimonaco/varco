# JSON output of `kubectl varco can-reach`

```sh
kubectl varco can-reach deploy/frontend svc/backend -n shop --port 80 -o json
```

With `-o json`, the command prints one JSON document on standard output: a verdict, or an error document when it exits with 2. The text output (the default) is for people and its wording can change, so scripts and coding agents should read this format. Without `--port` the question is which ports are reachable, and the verdict carries port sets (see Ports).

There are two cases with no document. Help (`--help`) is always text. If writing to standard output itself fails, the error goes to standard error only. A script can treat exit 2 with an empty standard output as a usage error.

Standard error carries one line, `error: <message>`, when the command fails, and nothing otherwise.

The JSON Schema is `docs/verdict.schema.json`. With `-f`, `--without-policy` or `--without-cluster-policy` the document has `before`, `after` and `changed` in place of `verdict` (see Overlays).

## Versioning

Every document starts with `"formatVersion": 1`. A key is never removed or renamed without a new format version. New keys can be added within a version, so readers must ignore keys they do not know. The test suite keeps the list of every key path in `internal/cli/testdata/json-format-v1.keys` and fails on any change to it, so adding a key is a deliberate edit of that file.

The same input always gives the same bytes. Groups, pairs, policies, rules, warnings and excluded pods are sorted, never in the order objects were read. Lists are always present, `[]` rather than `null`, and `labels` is always an object.

## Exit codes

| Exit | Document | Meaning |
|------|----------|---------|
| 0 | verdict | reachable |
| 1 | verdict | not reachable, or reachable for only some destination pods (`result` is `NotReachable` or `Partial`) |
| 2 | error | usage, input or cluster access error |
| 3 | verdict | undetermined: something needed for the answer could not be read or evaluated |

## Verdict document

```json
{
  "formatVersion": 1,
  "context": { "name": "kind-dev", "cluster": "kind-dev" },
  "query": {
    "source": { "kind": "Deployment", "namespace": "shop", "name": "frontend" },
    "destination": { "kind": "Service", "namespace": "shop", "name": "backend" },
    "port": { "number": 80, "protocol": "TCP" },
    "podPort": { "number": 8080, "protocol": "TCP" }
  },
  "verdict": {
    "result": "NotReachable",
    "summary": "frontend cannot reach backend on 80/TCP: ingress blocked by shop/default-deny",
    "groups": [ ... ],
    "pairs": [ ... ],
    "excluded": [],
    "warnings": [ ... ]
  }
}
```

`context` is the kubeconfig context and cluster the answer was computed from. Without a kubeconfig context (only `--server` and `--token`, or kubectl running inside a pod), `name` is `(none)`.

`query.source` and `query.destination` are either `kind`, `namespace` and `name`, or `ip`. `ip` is always a CIDR, so `ip/203.0.113.7` on the command line is `"203.0.113.7/32"` here, while the summary and the text output show the bare address. `port` is the `--port` value and is absent without `--port`. `podPort` is present when the destination is a Service: the Service port translated to the port on the pods, which is the port policies are matched against.

`verdict.result` is `Reachable`, `NotReachable`, `Partial` or `Undetermined`. `verdict.summary` says the same in one English sentence, naming the side and the policies that decided it. It is meant to be shown to people as it is.

### Groups

`verdict.groups` lists the pods the verdict covers, grouped so that every pod of a group gets the same verdict. Each group has:

- `id`: `source:` or `destination:` followed by `namespace/first pod name`, or by the CIDR for an `ip/` endpoint. Pairs refer to groups by this ID.
- `namespace` and `labels`.
- `origin`: `Running` for pods that exist, `NotDeployed` for a workload with no usable pod, evaluated on its pod template, or `External` for an `ip/` endpoint, which also has `cidr`.
- `pods`: each with `name` and `ips` (both families on a dual-stack pod, empty for a `NotDeployed` pod).

### Pairs and sides

`verdict.pairs` has one entry per source group and destination group: `source` and `destination` (group IDs), `result`, `selfTraffic`, and the two sides, `egress` for the source and `ingress` for the destination. A pair is `NotReachable` when either side is `Blocked`, `Undetermined` when a side is `Unknown` and neither is `Blocked`, and `Reachable` otherwise. `selfTraffic` is true when a pod is asked to reach itself, which is always `Reachable`.

Each side has `direction`, `state`, and:

- `selecting`: the NetworkPolicies that select the group for that direction, as `namespace/name`.
- `allowing`: the rules that allow the connection, each with `layer`, `policy`, `direction` and `rule`, plus `peer` and `port` unless the rule's peer or port list is empty. Indexes start at 0 and point into the policy's `ingress` or `egress` list, then into the rule's peers and ports (`from`/`to` and `protocols` for a ClusterNetworkPolicy).
- `missing`: what could not be read or evaluated, with `namespace`, `kind`, and `name` and `field` when they apply. `{"namespace": "shop", "kind": "NetworkPolicy"}` means the policies of `shop` could not be read; a `field` names a policy field this release cannot evaluate.
- `ports`: without `--port`, the ports this side allows towards the other group, as a port set (see Ports).
- `warnings`.

On clusters with the Network Policy API, a side that a ClusterNetworkPolicy selects, or whose cluster policies could not all be read, also has:

- `layer`: the layer that decided the side, `Admin`, `NetworkPolicy`, `Baseline` or `Default` (nothing decided, so Kubernetes allows), and empty when the side could not be decided. Without `--port` each port may be decided by a different layer: `layer` is the last one any port reached, and `allowing`, `denying` and `passed` hold the rules of every port. Layers run in that order; a policy in `selecting` or `clusterSelecting` whose layer comes after `layer` was not consulted. A ClusterNetworkPolicy of the deciding tier that is not among the rules may have been evaluated without matching or skipped after the decision or a Pass.
- `clusterSelecting`: the ClusterNetworkPolicies whose subject selects the group and that have rules for the direction, as `{"name", "layer"}`, in evaluation order.
- `denying`: the ClusterNetworkPolicy Deny rules that decided the side.
- `passed`: the Pass rules met before the deciding layer, in evaluation order.

A rule of a ClusterNetworkPolicy has `layer` `Admin` or `Baseline`, `policy` its name without namespace, `action` (`Accept`, `Deny` or `Pass`) and `ruleName` when the rule has a name.

In `missing`, the cluster-scoped kinds `ClusterNetworkPolicy`, `AdminNetworkPolicy` and `BaselineAdminNetworkPolicy` have an empty `namespace`:

- without `name`, the list of that kind could not be read;
- an `AdminNetworkPolicy` or `BaselineAdminNetworkPolicy` with a `name` is an object of the earlier API, which varco does not evaluate;
- `field` `spec.priority` marks a ClusterNetworkPolicy that shares its tier and priority with one acting differently on the same traffic.

When the ClusterNetworkPolicies or the earlier AdminNetworkPolicies could not all be read, or the earlier ones exist, each side keeps the state the evaluated layers give, with the reason in `missing`, and every pair is `Undetermined`: a policy varco could not evaluate may override any side. On such a side `missing` is not empty although its state is not `Unknown`.

None of these keys appear on clusters without the API.

| `state` | Meaning |
|---------|---------|
| `NotIsolated` | no policy selects the group for this direction, so everything is allowed |
| `Allowed` | the group is isolated and at least one rule allows the connection, or a ClusterNetworkPolicy accepts it |
| `Blocked` | the group is isolated and no rule allows the connection, or a ClusterNetworkPolicy denies it |
| `Unknown` | a forbidden read or a policy varco cannot evaluate prevents a decision |
| `OutsideCluster` | the side is an `ip/` endpoint, which no NetworkPolicy governs |

### Ports

Without `--port`, every pair and both of its sides have `ports`, a port set: an object with one key per protocol (`TCP`, `UDP`, `SCTP`), each a list of `{"from": 8080, "to": 8080}` ranges in ascending order. A protocol missing from the object allows nothing, so `{}` is the empty set, and a side that is not isolated has 1 to 65535 for every protocol. The pair's `ports` is what both sides allow; the pair is `Reachable` only when it is not empty. `allowing` then lists the rules that contribute ports, without a `port` index. With `--port` there is no `ports` field. Without it, `ports` is also absent on an `Unknown` side and on an `Undetermined` pair, where the set cannot be known in full; `{}` always means that nothing is allowed.

To find the destination pods a source cannot reach, take the pairs whose `result` is not `Reachable` and look up their `destination` in `groups`. To see why a verdict is `Undetermined`, read `missing` on the `Unknown` sides.

### Excluded pods and warnings

`verdict.excluded` lists pods NetworkPolicies do not apply to, with `pod` (`namespace/name`) and `reason` (`HostNetwork`, `NoIP`, `Terminated`).

`verdict.warnings` collects every warning of every side, plus notes about the query, and always contains the note that verdicts reflect declared policies while enforcement depends on the network plugin. Warnings can appear with any result.

### Overlays

With `-f`, `--without-policy` or `--without-cluster-policy`, varco answers the question twice: on the cluster as it is (`before`) and on the cluster with the manifests applied and the policies removed (`after`). Both are verdicts in the shape above. `changed` lists, as `source` and `destination` group IDs, the pairs whose result or ports differ, and the pairs present in only one of the two verdicts; it is `[]` when nothing changed. The exit code follows `after`. The manifests are never sent to the cluster.

A workload given in `-f` is evaluated on one pod built from its template, with `origin` `AfterRollout` when it already exists and `NotDeployed` when it does not. When the source or destination exists only in `-f`, `before` evaluates that template, or that Service over the pods running today, against the policies in the cluster today. When the identity could not read the workload in the cluster, whether it already runs is unknown, and both verdicts are `Undetermined`.

## Error document

```json
{
  "formatVersion": 1,
  "error": {
    "code": "TargetNotFound",
    "message": "shop/deployment/nope not found",
    "target": "shop/deployment/nope"
  }
}
```

`target` is present when the error is about one argument. The codes are fixed. A new code is a format change.

| Code | Cause |
|------|-------|
| `UsageError` | invalid arguments or flags (an unknown flag, an unknown `-o` value, a name that is not a valid Kubernetes name), a Service as source, two `ip/` endpoints, an invalid `--port`, a Service without the queried port, a Service destination without `--port`, a `--without-policy` value that is not `NAMESPACE/NAME` or names a namespace that is neither the source's nor the destination's, a `--without-cluster-policy` value that is not a valid Kubernetes name |
| `TargetNotFound` | the source or destination does not exist (message ends with "not found") or its read was forbidden (message ends with "access is forbidden") |
| `UnsupportedKind` | a target kind varco does not resolve, such as `configmap/` |
| `InvalidManifest` | a `-f` file that cannot be read, a document that is not YAML or JSON, a kind varco does not evaluate, a field the API server would reject, an object without a name, or no objects at all |
| `PolicyNotFound` | a `--without-policy` policy that is neither in its namespace in the cluster nor in the `-f` manifests, or a `--without-cluster-policy` ClusterNetworkPolicy that is neither in the cluster nor in the `-f` manifests |
| `KubectlFailed` | kubectl could not run, or failed for a reason other than a forbidden read |
