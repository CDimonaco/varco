# `kubectl varco can-reach` reference

## Synopsis

```text
kubectl varco can-reach <source> <destination> [flags]
```

`<source>`: `pod/NAME`, `deployment/NAME`, `statefulset/NAME`, `daemonset/NAME`,
`replicaset/NAME`, `job/NAME` (short names `po`, `deploy`, `sts`, `ds`, `rs` accepted), or
`ip/ADDRESS[/PREFIX]`.

`<destination>`: same as source, plus `service/NAME` (`svc`).

## Flags

| Flag | Default | Meaning |
|------|---------|---------|
| `-n, --namespace` | context namespace, else `default` | source namespace |
| `--to-namespace` | value of `-n` | destination namespace |
| `--port` | none | `PORT[/PROTOCOL]`, protocol `TCP`, `UDP` or `SCTP`, default `TCP`; without it the answer is the set of reachable ports; required when the destination is a Service |
| `-f, --filename` | none | manifest file or directory, repeatable |
| `--without-policy` | none | `NAMESPACE/NAME`, repeatable |
| `--without-cluster-policy` | none | `NAME` of a ClusterNetworkPolicy, repeatable |
| `-o, --output` | `text` | `text` or `json` |
| `-h, --help` | | usage, shown as `kubectl varco` when run as a plugin |

Passed unchanged to every kubectl call (the connection and identity subset of `kubectl
options`): `--kubeconfig`, `--context`, `--cluster`, `--user`, `-s/--server`, `--token`,
`--username`, `--password`, `--as`, `--as-group`, `--as-uid`, `--as-user-extra`,
`--certificate-authority`, `--client-certificate`, `--client-key`, `--insecure-skip-tls-verify`,
`--tls-server-name`, `--proxy-url`, `--request-timeout`, `--disable-compression`, `--cache-dir`,
`--kuberc`. Logging and profiling flags of kubectl are not passed. `-A/--all-namespaces` is not
offered: a question about two endpoints has no meaning across all namespaces.

Directories given to `-f` are read non-recursively, files ending in `.yaml`, `.yml` or `.json`,
like `kubectl apply -f`. `-f` accepts ClusterNetworkPolicy manifests, `policy.networking.k8s.io`
`v1beta1` and `v1alpha2`: one replaces the cluster's ClusterNetworkPolicy of the same name, or is
added. `--without-cluster-policy NAME` leaves a ClusterNetworkPolicy out of the after evaluation.
A ClusterNetworkPolicy is cluster-scoped and has no namespace, so the flag takes a name, not
`NAMESPACE/NAME`. When varco cannot list the cluster's ClusterNetworkPolicies, it cannot tell
whether the NAME exists, and the answer is undetermined instead.

## Streams and exit codes

stdout carries the answer (text or JSON). stderr carries diagnostics and errors. With `-o json`
an exit 2 also prints an error document on stdout (see `verdict.schema.json`, `error`), so a
caller always gets one JSON document. Output is byte-identical for the same inputs, and never
contains prompts, paging or color.

| Exit | Meaning |
|------|---------|
| 0 | reachable |
| 1 | not reachable, or partially reachable |
| 2 | usage, input or cluster access error (not a forbidden read) |
| 3 | undetermined |

With an overlay, the exit code follows the after verdict.

## Text output

The layout below is the contract for sections and their order. Wording inside a section can
change without a format version, so scripts must use `-o json`.

```text
Context: kind-dev (cluster kind-dev)
Query: shop/deployment/frontend -> shop/service/backend on 80/TCP (service), 8080/TCP on the pods

Result: NOT REACHABLE
frontend cannot reach backend on 80/TCP: ingress blocked by shop/default-deny

[1] shop/frontend-1,frontend-2 [app=frontend] -> shop/backend-1,backend-2 [app=backend]
    NOT REACHABLE
    egress:   not isolated
    ingress:  blocked: no rule of shop/default-deny allows 8080/TCP from shop/frontend-1,frontend-2 [app=frontend]

Excluded: none
Note: verdicts reflect declared NetworkPolicies; enforcement depends on the cluster network plugin
```

The sections, in order:

- `Context:` the kubeconfig context and the cluster, overridden by `--cluster` or `--server`.
- `Query:` source, destination and port, plus the pod port when a Service translates it.
- `Result:` the result in capitals, then the summary sentence on the next line.
- One numbered block per pair of pod groups, also when there is only one: the two groups, the
  pair result, then one line per side (`egress:`, `ingress:`) with its state, the policies that
  select it, the rule that allows it, and what could not be evaluated. A blocked side names the
  port and the other group. A pod talking to itself says so on the pair result line.
- `Excluded:` one line per excluded pod with its reason, or `none`.
- `Warning:` one line per warning.
- `Note:` the enforcement note.

With ClusterNetworkPolicies, a side decided by the Admin or Baseline tier says `accepted by` or
`denied by` and names the tier, the policy, the rule and its name when it has one, and each Pass
rule the evaluation went through. NetworkPolicies that select the side but were not consulted,
because the Admin tier decided, are marked so:

```text
    ingress:  denied by admin policy deny-shop ingress[0] (block-shop)
              selected by shop/allow-frontend (not consulted)
```

```text
    ingress:  allowed by shop/allow-frontend ingress[0].from[0].ports[0]
              passed by admin policy hand-over ingress[0] (to-namespaces)
              selected by shop/allow-frontend
```

Other ClusterNetworkPolicies that select the side are listed on a `selected by` line, marked
`(not consulted)` when their tier comes after the one that decided. What varco could not evaluate
is listed on `not evaluated:` lines, such as two ClusterNetworkPolicies of the same tier and
priority that act differently, a ClusterNetworkPolicy list that could not be read, or
AdminNetworkPolicies of the earlier API. When the cluster policies could not all be read, a side
keeps the state of the layers varco did evaluate and the pair is undetermined. A side decided by a
NetworkPolicy or by nothing reads as before, so clusters without the Network Policy API print
exactly what they printed before.

Without `--port`, the `Query:` line says `on any port`, and the result line of a reachable pair
is replaced by the allowed set:

```text
Reachable on: 8080/TCP, 9090/TCP, 30000-30010/TCP
Blocked: every other port and protocol
```

The `Blocked:` line is left out when every port is reachable. A pair that is not reachable or
undetermined keeps its result line, and an allowed side ends with the ports it allows.

With ClusterNetworkPolicies each port may be decided by a different tier. An allowed side then
also lists the rules that deny its other ports, `allowed by default` names the ports no rule
decided, and a blocked side says when NetworkPolicies block the ports the deny rules left:

```text
    ingress:  allowed by default on 1025-65535/TCP, 1-65535/UDP, 1-65535/SCTP
              denied by baseline policy low-closed ingress[0]
```

```text
    ingress:  denied by admin policy no-http ingress[0]
              blocked: no rule of shop/allow-frontend allows the other ports
```

With an overlay, two sections `Before` and `After`, and a `Changed` line per group pair whose
result or ports differ, or `Changed: none`.
