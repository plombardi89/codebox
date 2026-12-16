GOCMD=go
# Formatting uses golangci-lint's own formatters, configured in .golangci.yaml.
GOFMTCMD=golangci-lint fmt -c .golangci.yaml
GOBUILD=$(GOCMD) build
GOTEST=$(GOCMD) test
# Must match GOLANGCI_VERSION in .github/workflows/checks.yml. Formatter and
# linter config keys change between minor versions, so a skew shows up as a
# config-schema failure in CI rather than a lint finding.
GOLANGCI_VERSION=2.15.0
GOLINT=golangci-lint run -c .golangci.yaml
# golangci-lint's misspell checks only Go files; this one checks the Markdown,
# at a pinned version run with 'go run' so that nothing needs installing.
MISSPELL=$(GOCMD) run github.com/golangci/misspell/cmd/misspell@v0.8.0
# Release builds, configured in .goreleaser.yaml. Must match GORELEASER_VERSION
# in .github/workflows/checks.yml, ci.yml and release.yml. Run with 'go run', as
# misspell is, so that nothing needs installing.
GORELEASER_VERSION=v2.20.6
GORELEASER=$(GOCMD) run github.com/goreleaser/goreleaser/v2@$(GORELEASER_VERSION)

# Minimum total statement coverage enforced by `make cover`. This is a ratchet:
# it should only ever go up. Raise it as phases land.
COVER_MIN=86

COVERPROFILE=tmp/cover.out

# Version metadata injected into the binary. VERSION can be overridden by a
# release process; otherwise the git describe output is used, and the binary
# falls back to Go's embedded build info when even that is unavailable. Only
# version tags count: the edge release's tag, which moves with main, does not.
VERSION?=$(shell git describe --tags --match 'v[0-9]*' --always --dirty 2>/dev/null)
COMMIT?=$(shell git rev-parse HEAD 2>/dev/null)
DATE?=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)
VERSIONPKG=github.com/plombardi89/codebox/internal/version
LDFLAGS=-ldflags "-s -w \
	-X $(VERSIONPKG).version=$(VERSION) \
	-X $(VERSIONPKG).commit=$(COMMIT) \
	-X $(VERSIONPKG).date=$(DATE)"

.PHONY: lint-version default all codebox fmt fmt-check lint spelling test integration cover cover-html check tidy clean \
	release-check snapshot

default: fmt lint codebox

all: check codebox

codebox:
	$(GOBUILD) $(LDFLAGS) -o bin/codebox ./cmd/codebox

# fmt rewrites files in place. Never run this in CI.
fmt:
	$(GOLINT) --fix ./...
	$(GOFMTCMD)

# fmt-check is read-only and is what CI runs.
fmt-check:
	@if [ -n "$$($(GOFMTCMD) --diff)" ]; then \
		echo "Some files are not formatted. Run 'make fmt' to fix:"; \
		$(GOFMTCMD) --diff; \
		exit 1; \
	fi

# lint-version fails fast on a local/CI tool skew.
lint-version:
	@have=$$(golangci-lint version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1); \
	if [ "$$have" != "$(GOLANGCI_VERSION)" ]; then \
		echo "golangci-lint $$have is installed but this project pins $(GOLANGCI_VERSION)."; \
		echo "CI uses the pinned version, and config keys differ between releases."; \
		exit 1; \
	fi

# lint is read-only so it is safe for CI.
lint: lint-version spelling
	$(GOLINT) ./...

# spelling fails on British spellings in the Markdown files, as golangci-lint's
# misspell does in the Go code, and with the same settings: hack/misspell.csv
# and '-i' must match extra-words and ignore-rules in .golangci.yaml.
spelling:
	$(MISSPELL) -locale US -i normalis -dict hack/misspell.csv -error $$(git ls-files '*.md')

test:
	$(GOTEST) ./...

# Only an explicit choice of provider may start a live test.
integration: codebox
	@case "$$PROVIDER" in azure|hetzner|podman) ;; *) echo 'Usage: make integration PROVIDER=azure|hetzner|podman' >&2; exit 2;; esac
	$(GOTEST) -v -count=1 -timeout=90m ./hack/integration -args -provider="$$PROVIDER"

cover:
	@mkdir -p tmp
	$(GOTEST) -covermode=atomic -coverpkg=./... -coverprofile=$(COVERPROFILE) ./...
	@total=$$($(GOCMD) tool cover -func=$(COVERPROFILE) | tail -1 | grep -oE '[0-9]+\.[0-9]+'); \
	awk -v t="$$total" -v m="$(COVER_MIN)" 'BEGIN { \
		if (t+0 < m+0) { printf "FAIL: coverage %s%% is below minimum %s%%\n", t, m; exit 1 } \
		printf "OK: coverage %s%% meets minimum %s%%\n", t, m \
	}'

cover-html: cover
	$(GOCMD) tool cover -html=$(COVERPROFILE)

# check is the gate: everything CI runs, minus the build. The suite runs once,
# under the race detector, for both the tests and the coverage floor.
check: fmt-check lint
	$(MAKE) cover GOTEST="$(GOTEST) -race"

tidy:
	$(GOCMD) mod tidy

# release-check validates .goreleaser.yaml.
release-check:
	$(GORELEASER) check

# snapshot builds what a release would publish, into dist/, without publishing
# anything: the archive, with its binary, and checksums.txt.
snapshot:
	$(GORELEASER) release --snapshot --clean

clean:
	rm -rf bin/ dist/ tmp/cover.out
