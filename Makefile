# Every task CI runs is a target here, so a green local run predicts a green CI run.
# Tool versions come from .tool-versions (asdf).

.PHONY: build fmt fmt-check lint tidy-check test deps-check vuln zizmor e2e

build:
	go build -o bin/kubectl-varco ./cmd/kubectl-varco

fmt:
	golangci-lint fmt

fmt-check:
	golangci-lint fmt --diff

lint:
	golangci-lint run --build-tags e2e

tidy-check:
	go mod tidy -diff

test:
	go test ./...

# The binary reaches clusters only through kubectl, never through client-go, so
# client-go may appear in tests but never in the binary's dependency graph. The graph is checked
# for every target platform, because build tags can pull imports in on one platform only, and a
# failing go list fails the target instead of looking like an empty graph.
deps-check:
	@for os in linux darwin; do \
		deps=$$(GOOS=$$os go list -deps ./cmd/kubectl-varco) || exit 1; \
		if echo "$$deps" | grep -Eq '^k8s.io/client-go(/|$$)'; then \
			echo "k8s.io/client-go is linked into kubectl-varco on $$os"; exit 1; \
		fi; \
	done

vuln:
	go tool govulncheck ./...

zizmor:
	uvx zizmor@1.33.1 .github/workflows

# Creates the kind cluster varco-e2e, runs the suite against it and deletes it. Needs Docker,
# kind and kubectl; VARCO_E2E_KEEP=1 keeps the cluster.
e2e:
	go test -tags e2e -count=1 -timeout 20m ./e2e/...
