GO      ?= go
BINARY  := agentguard
MAIN    := ./cmd/agentguard

.PHONY: help build test lint tidy clean

help:
	@echo "Available targets:"
	@echo "  build   — compile the binary to ./$(BINARY)"
	@echo "  test    — run all tests with race detector"
	@echo "  lint    — run go vet (add golangci-lint when available)"
	@echo "  tidy    — tidy and verify go.mod / go.sum"
	@echo "  clean   — remove built binary"

build:
	$(GO) build -o $(BINARY) $(MAIN)

test:
	$(GO) test -race -count=1 ./...

lint:
	$(GO) vet ./...

tidy:
	$(GO) mod tidy
	$(GO) mod verify

clean:
	rm -f $(BINARY)
