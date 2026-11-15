# Unified build entry points. All builds are pure Go (CGO disabled) and use
# -trimpath. Override VERSION to inject a release semver:
#   make cross VERSION=1.2.3

MODULE  := github.com/blue126/remotecc-client
VERSION ?= 0.0.0-dev
GO      ?= go
LDFLAGS := -X $(MODULE)/internal/buildinfo.Version=$(VERSION)
GOEXE   := $(shell $(GO) env GOEXE)

TARGETS := darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64 windows/arm64

.PHONY: build test cross clean check-version

check-version:
	@if [ -z "$(strip $(VERSION))" ]; then \
		echo "error: VERSION is empty; omit it for 0.0.0-dev or set e.g. VERSION=1.2.3" >&2; \
		exit 1; \
	fi

build: check-version
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/remotecc$(GOEXE) ./cmd/remotecc

test:
	$(GO) vet ./...
	$(GO) test -race ./...

cross: check-version
	@mkdir -p dist
	@set -e; for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; ext=""; \
		if [ "$$os" = "windows" ]; then ext=".exe"; fi; \
		out="dist/remotecc_$${os}_$${arch}$${ext}"; \
		echo "building $$out"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o "$$out" ./cmd/remotecc; \
	done

clean:
	rm -rf bin dist
