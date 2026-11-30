# Working in varco

These rules apply to every person and every coding agent working in this repository, for any
task: a new feature, a bug fix, a refactor, a one-line change. The principles come first and win
over everything else in this file.

## What varco is

A kubectl plugin, `kubectl varco`, that tells which pods can reach which according to the
NetworkPolicies declared in a cluster, and a Go library that does the evaluation.

| Path | Content |
|------|---------|
| `cmd/kubectl-varco/` | the binary, wiring only |
| `pkg/engine/` | the public library: pure evaluation, no I/O |
| `internal/kube/` | everything that runs kubectl or reads files |
| `internal/cli/` | flags, text and JSON rendering, exit codes |
| `e2e/` | end-to-end suite on kind, build tag `e2e` |
| `docs/` | the command reference, the JSON format and its schema |

## Principles

### I. Upstream semantics are the source of truth

varco answers what the declared policies allow, following the Kubernetes API semantics exactly.

- Every evaluation rule in the engine cites the upstream document it implements: the Kubernetes
  API reference, the NetworkPolicy documentation, the Network Policy API for later policy kinds.
- Upstream conformance cases and truth tables are the test oracles wherever they exist.
- When upstream is ambiguous or a case is not covered, the engine reports the case as
  unsupported or undetermined. It never guesses a verdict.
- varco reports declared intent, and its output says that enforcement depends on the network
  plugin.

A reachability tool that is wrong in silence is worse than no tool, and upstream is precise
enough to make every verdict checkable.

### II. Read-only and local

- varco never writes to a cluster: no create, update, patch, delete or apply.
- Cluster state is read through `kubectl` on the current context. kubectl's connection and
  identity flags (`--context`, `--kubeconfig`, `--as` and the rest) are passed through
  unchanged, so every auth method kubectl supports works without extra code.
- Unapplied manifests given with `-f` are an in-memory overlay on the snapshot. They never reach
  the cluster.
- Every output shows the context and cluster it was computed from.
- A web UI, when there is one, binds to localhost only.

The tool must be safe to run against any cluster, production included, to ask a question and
get an answer.

### III. Pure engine, thin frontends

- The evaluation engine is a pure function: Kubernetes objects in, verdicts out. No I/O, no
  kubectl calls, no clock, no globals.
- The CLI, and any later frontend, is a thin layer over the same engine and contains no policy
  logic.
- What-if comparisons run the engine twice, on the snapshot and on the snapshot plus overlay,
  and diff the results.
- The engine is a public library, `github.com/CDimonaco/varco/pkg/engine`. The CLI uses it only
  through its exported API, like any other caller. Everything that is not the engine lives under
  `internal/`.

One engine means frontends cannot disagree, and a pure engine is testable on its own.

### IV. Every verdict explains itself

- A connection is allowed only when the source egress side and the destination ingress side
  both allow it. Every verdict reports both sides separately: whether each side is isolated, and
  which policy and rule allowed or blocked it.
- Evaluation follows an ordered layer model (cluster admin tier, NetworkPolicy, cluster baseline
  tier), even while only NetworkPolicy is implemented, so later policy kinds slot in without
  redefining verdicts.
- A verdict without a port is the set of allowed ports and protocols, not a boolean.

Most NetworkPolicy mistakes come from looking at one side only. The explanation is the product.

### V. Behavior is tested before it is built

- Every behavior a change introduces becomes an automated test before the code that makes it
  pass is written. A bug fix starts with a test that fails.
- Engine tests are table-driven over Kubernetes objects. CLI tests are golden-output tests that
  also assert the exit code. Neither needs a cluster.
- End-to-end tests run on a kind cluster the suite creates and deletes. They deploy workloads and
  policies, run `kubectl-varco` against the cluster, and check every verdict against real
  traffic between pods. kind enforces NetworkPolicy with the upstream reference implementation,
  kube-network-policies, so a mismatch is a varco bug.
- Every behavior that involves cluster state has an end-to-end test.

If a behavior cannot be written as a test, it is not understood well enough yet, and checking
verdicts against real traffic is the only proof that the engine reads the semantics the way the
reference implementation does.

### VI. Honest output, minimal scope

- Partial answers are stated as such. If only some pods of a workload are reachable, the output
  says how many and which.
- Pods outside NetworkPolicy scope (host network, no IP, terminated) are excluded and the
  exclusion is shown.
- Nothing is built that was not asked for: no speculative flags, no abstraction with a single
  implementation, no dependency for what a few lines can do.

Users act on these answers, so the tool never looks more certain than it is.

### VII. Documented code

- Every exported identifier of `pkg/engine` has a doc comment that renders correctly on
  pkg.go.dev and in editor hovers. The package has a package comment and runnable examples.
- Complex logic, nested algorithms and every evaluation rule are commented, line by line where
  the logic is dense, and a rule's comment cites the upstream document it implements.
- `cmd/` and `internal/` follow the same rules.
- A change that alters behavior updates the comments and docs it makes wrong in the same pull
  request.

The engine is meant to be imported, and its semantics are subtle enough that the reason for each
line has to stay next to the line.

## Technical constraints

- Go, shipped as a single binary named `kubectl-varco` so it works as a kubectl plugin. A web UI,
  when there is one, is static assets embedded with `embed`.
- Cluster access only through `kubectl get ... -o json`. No client-go in the binary unless kubectl
  is proven not to be enough.
- The first release evaluates standard `networking.k8s.io/v1` NetworkPolicy only. Planned next:
  `ClusterNetworkPolicy` (`policy.networking.k8s.io/v1alpha2`), then the L3/L4 subset of Cilium
  policies. Service mesh authorization policies are out of scope.
- Logging is structured (`log/slog`) and goes to stderr. stdout carries only the answer.
- The stack. Changing an entry needs a reason written down in the pull request:
  - Go 1.27, one module, layout `cmd/`, `pkg/`, `internal/`.
  - `k8s.io/api` and `k8s.io/apimachinery` for types, selectors and YAML decoding.
  - `github.com/spf13/cobra` for the CLI.
  - Tests: `github.com/stretchr/testify` suites; end-to-end with the kind provider of
    `sigs.k8s.io/e2e-framework` on kind, with agnhost probes. client-go is allowed as a test-only
    dependency and is never linked into the binary.
  - golangci-lint with the maratori golden config at the matching tag, govulncheck, zizmor.
  - Tool versions pinned in `.tool-versions` and managed with asdf; every task is a `Makefile`
    target.

## Setup and commands

Install the pinned tools with asdf (`asdf install`) and do not use other versions. Every task is
a make target, the same ones CI runs:

```sh
make build        # bin/kubectl-varco
make fmt-check    # formatting, fails on any diff (make fmt fixes it)
make lint         # golangci-lint, gosec included
make tidy-check   # go.mod and go.sum are tidy
make test         # unit and golden tests, no cluster needed
make deps-check   # client-go is not linked into the binary
make vuln         # govulncheck
make zizmor       # GitHub Actions workflow checks
make e2e          # creates a kind cluster, runs the suite, deletes the cluster
```

CI runs on GitHub Actions for every pull request and every push to `main`: format, lint, tidy,
unit and golden tests, the client-go dependency check, the security job and the end-to-end suite.
Before pushing, run every target the change touches. A change to Go code needs at least
`fmt-check`, `lint`, `tidy-check` and `test`.

## Changes

- Write the test first, then the code (principle V).
- A change that alters user-visible behavior updates `README.md` and `docs/` in the same pull
  request.
- Never write a design document nobody asked for. If a change looks like it needs one, say so and
  stop.

## Go code

- Follow the surrounding code first, then https://go.dev/doc/effective_go and
  https://go.dev/wiki/CodeReviewComments.
- `pkg/engine` stays pure: no I/O, no clock, no globals, no logging. Callers pass everything in.
- No package-level mutable state and no exported singletons (logger, config, clients).
  Dependencies are passed explicitly; `cmd/kubectl-varco/main.go` is the only place that builds
  them.
- Non-trivial setup goes into a named constructor (`NewX`) next to the type it builds. Call
  sites do not assemble objects inline with many fields.
- Prefer straight top-to-bottom code. Do not split sequential logic into helpers that make the
  reader jump around.
- Configuration comes only from flags, parsed and validated once in `internal/cli`. No
  `os.Getenv` anywhere else; kubectl reads its own environment.
- Errors: return them, wrap with `fmt.Errorf("...: %w", err)`, lowercase messages without
  trailing punctuation. Errors that callers must tell apart are typed or sentinel errors in the
  package that returns them. No `panic` outside `main` and test helpers.
- Logging uses `log/slog`, writes to stderr, and never logs tokens or kubeconfig contents.
  stdout carries only the command's answer.
- No new dependency for what a few lines of standard library do. Every new dependency is
  justified in the pull request.
- Run formatters only on files you created or changed, and review the diff. Do not ship
  reformatting of lines you did not touch.

## Comments and documentation

- Comments are in English.
- Every exported identifier in `pkg/engine` has a doc comment written for pkg.go.dev and editor
  hovers (https://go.dev/doc/comment): it starts with the identifier's name, uses full sentences,
  and links related identifiers with `[Name]`. The package comment lives in `doc.go`.
  Runnable examples go in `example_test.go`.
- Comment complex logic and nested algorithms, line by line where the logic is dense. Every
  evaluation rule cites the upstream document or upstream code it implements.
- Do not comment what the code already says. A comment explains why, or what a dense block
  does.
- `cmd/` and `internal/` follow the same rules.
- When behavior changes, fix the comments and docs it makes wrong in the same change.

## Tests

- Tests use testify suites (`suite.Suite`), `require` for preconditions, `assert` for checks.
- Engine tests are table-driven. Cases ported from the upstream netpol suite name the upstream
  case they reproduce.
- CLI golden files live in `testdata/` and are refreshed with `go test ./internal/cli -update`.
  Review every golden diff before committing it.
- End-to-end tests compare varco's verdict with real traffic. Never change an expected result
  to make an e2e test pass without finding out which side is wrong.

## Text that is not code

Docs, README, commit messages, pull request descriptions, review replies:

- Written in English.
- If the agent has the humanizer skill (https://github.com/blader/humanizer), run every such
  text through it before writing or publishing it. An agent without the skill skips this step.
- Text meant to be pasted into GitHub or chat is not hard wrapped: one line per paragraph or
  bullet.

## Git and pull requests

- Work on plain git branches in the repository checkout, one branch per pull request, created
  from the branch below in the stack. Use git worktrees only when several agents implement
  features in parallel, and remove them when their pull requests are pushed.
- Keep a pull request to about 400 hand-written lines of code and tests, so a person can review
  it in one sitting. Golden files and test data count apart; name them in the description.
- Commits are atomic: one logical change each, and every commit builds and passes the tests on
  its own.
- Conventional commits: `type(scope): description`. A body only for a reason the diff cannot
  show, a few sentences at most. No per-file lists, no "follow-up coming" teasers.
- No AI attribution anywhere: no `Co-Authored-By` trailer for an AI, no "Generated with" lines in
  pull requests or comments.
- Never bump versions or add breaking-change markers (`feat!:`, `BREAKING CHANGE:`) without the
  maintainer's explicit ok.
- Never bypass hooks (`--no-verify`).
- Pull requests open as drafts, reference their issue (`Closes #N`), and are tracked in the
  GitHub Project linked to the repository. The description gives context, the problem, the fix
  and a review guide with `file:line` entries in reading order. No "Files changed" or "Test
  plan" sections.
- Nothing is pushed, opened, commented or published without the maintainer's explicit ok for
  that action.
- A pull request merges only with CI green.
