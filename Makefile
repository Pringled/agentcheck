GO      ?= go
BINARY  := agentscan
MAIN    := ./cmd/agentscan

VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
COMMIT  := $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
DATE    := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -s -w \
	-X main.version=$(VERSION) \
	-X main.commit=$(COMMIT) \
	-X main.date=$(DATE)

.PHONY: help build test lint lint-fix tidy clean snapshot release-dry-run hooks

help:
	@echo "Available targets:"
	@echo "  build           — compile the binary to ./$(BINARY)"
	@echo "  test            — run all tests with race detector"
	@echo "  lint            — run golangci-lint"
	@echo "  lint-fix        — run golangci-lint with auto-fix"
	@echo "  tidy            — tidy and verify go.mod / go.sum"
	@echo "  clean           — remove built binary and dist/"
	@echo "  hooks           — install pre-commit hooks (run once after clone)"
	@echo "  snapshot        — build release archives locally (requires goreleaser)"
	@echo "  release-dry-run — dry-run the full release (no publish)"

build:
	$(GO) build -ldflags "$(LDFLAGS)" -o $(BINARY) $(MAIN)

test:
	$(GO) test -race -count=1 ./...

lint:
	golangci-lint run ./...

lint-fix:
	golangci-lint run --fix ./...

tidy:
	$(GO) mod tidy
	$(GO) mod verify

clean:
	rm -f $(BINARY)
	rm -rf dist/

hooks:
	pre-commit install

# Build release archives locally without publishing.
# Requires: goreleaser (brew install goreleaser)
snapshot:
	goreleaser release --snapshot --clean

# Full dry-run (validates .goreleaser.yml, builds, skips publish).
release-dry-run:
	goreleaser release --skip=publish --clean
