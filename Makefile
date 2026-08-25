GOCMD=go
GOFMT=gofumpt
GOBUILD=$(GOCMD) build
GOTEST=$(GOCMD) test
GOLINT=golangci-lint run -c .golangci.yaml

# Minimum total statement coverage enforced by `make cover`. This is a ratchet:
# it should only ever go up. Raise it as phases land.
COVER_MIN=25

COVERPROFILE=tmp/cover.out

# Version metadata injected into the binary. VERSION can be overridden by a
# release process; otherwise the git describe output is used, and the binary
# falls back to Go's embedded build info when even that is unavailable.
VERSION?=$(shell git describe --tags --always --dirty 2>/dev/null)
COMMIT?=$(shell git rev-parse HEAD 2>/dev/null)
DATE?=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)
VERSIONPKG=github.com/plombardi89/codebox/internal/version
LDFLAGS=-ldflags "-s -w \
	-X $(VERSIONPKG).version=$(VERSION) \
	-X $(VERSIONPKG).commit=$(COMMIT) \
	-X $(VERSIONPKG).date=$(DATE)"

.PHONY: default all codebox azure-token-inspect fmt lint test test-race cover cover-html check tidy clean

default: fmt lint codebox

all: check codebox

codebox:
	$(GOBUILD) $(LDFLAGS) -o bin/codebox ./cmd/codebox

azure-token-inspect:
	$(GOBUILD) -o bin/azure-token-inspect ./hack/cmd/azure-token-inspect

# fmt rewrites files in place. Never run this in CI.
fmt:
	$(GOLINT) --fix -E wsl_v5 ./...
	$(GOFMT) -w .

# lint is read-only so it is safe for CI.
lint:
	$(GOLINT) ./...

test:
	$(GOTEST) ./...

test-race:
	$(GOTEST) -race ./...

cover:
	@mkdir -p tmp
	$(GOTEST) -covermode=atomic -coverpkg=./... -coverprofile=$(COVERPROFILE) ./...
	@$(GOCMD) tool cover -func=$(COVERPROFILE) | tail -1
	@total=$$($(GOCMD) tool cover -func=$(COVERPROFILE) | tail -1 | grep -oE '[0-9]+\.[0-9]+'); \
	if [ "$$(printf '%s\n' "$$total" "$(COVER_MIN)" | sort -g | head -1)" != "$(COVER_MIN)" ]; then \
		echo "FAIL: coverage $$total% is below minimum $(COVER_MIN)%"; \
		exit 1; \
	fi; \
	echo "OK: coverage $$total% meets minimum $(COVER_MIN)%"

cover-html: cover
	$(GOCMD) tool cover -html=$(COVERPROFILE)

# check is the gate: everything CI runs, minus the build.
check: lint test-race cover

tidy:
	$(GOCMD) mod tidy

clean:
	rm -rf bin/ tmp/cover.out
