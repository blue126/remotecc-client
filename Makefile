# Unified build entry points. All builds are pure Go (CGO disabled) and use
# -trimpath. Override VERSION to inject a release semver:
#   make cross VERSION=1.2.3
# A development build (VERSION left at 0.0.0-dev) can trust extra device
# bundle test keys: the second line of minisign public key files, separated
# by commas (white space works too). Release builds ignore them, and make refuses to combine them with
# a release VERSION:
#   make checkbundle DEV_BUNDLE_KEYS=RWQ...,RWQ...

MODULE  := github.com/blue126/remotecc-client
VERSION ?= 0.0.0-dev
GO      ?= go
# The Go version of go.mod, on every computer: without this, a newer Go that is
# installed would be used as it is. The go command fetches it when needed.
export GOTOOLCHAIN := $(shell awk '$$1 == "toolchain" { print $$2 }' go.mod)
ifneq ($(shell GOTOOLCHAIN=$(GOTOOLCHAIN) $(GO) env GOVERSION),$(or $(GOTOOLCHAIN),none))
$(error $(GO) does not run the toolchain that go.mod names ($(or $(GOTOOLCHAIN),there is none)))
endif
DEV_BUNDLE_KEYS ?=
LDFLAGS := -X $(MODULE)/internal/buildinfo.Version=$(VERSION)
ifneq ($(strip $(DEV_BUNDLE_KEYS)),)
LDFLAGS += -X '$(MODULE)/internal/buildinfo.DevBundleKeys=$(strip $(DEV_BUNDLE_KEYS))'
endif
GOEXE   := $(shell $(GO) env GOEXE)

TARGETS := darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64 windows/arm64

# Files rendered by "go generate" from the result code registry
# (internal/core/codes), the manifest types (internal/core/bundle), the
# control protocol types (internal/core/control), the state file types
# (internal/core/state) and the release manifest types (internal/core/update).
# Never edit them by hand.
GENERATED := docs/contracts/result-codes.md docs/contracts/tui-copy.md docs/contracts/cli-output.schema.json docs/contracts/bundle-v3.schema.json docs/contracts/control-v1.schema.json docs/contracts/state-v1.schema.json docs/contracts/device-v1.schema.json docs/contracts/antirollback-v1.schema.json docs/contracts/release-v1.schema.json

# How long "make fuzz" spends on each target, and the package it fuzzes: the
# control protocol, which takes bytes from other processes.
FUZZTIME ?= 60s
FUZZPKG  := ./internal/core/control

.PHONY: build test check fuzz cross installer clean check-version generate check-generated vectors checkbundle

check-version:
	@if [ -z "$(strip $(VERSION))" ]; then \
		echo "error: VERSION is empty; omit it for 0.0.0-dev or set e.g. VERSION=1.2.3" >&2; \
		exit 1; \
	fi
	@if ! printf '%s\n' '$(VERSION)' | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$$'; then \
		echo "error: VERSION '$(VERSION)' is not a semver such as 1.2.3 (no leading v)" >&2; \
		exit 1; \
	fi
	@if [ -n "$(strip $(DEV_BUNDLE_KEYS))" ] && [ "$(VERSION)" != "0.0.0-dev" ]; then \
		echo "error: DEV_BUNDLE_KEYS is for development builds only; drop it or leave VERSION at 0.0.0-dev" >&2; \
		exit 1; \
	fi

build: check-version
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/remotecc$(GOEXE) ./cmd/remotecc

test:
	$(GO) vet ./...
	$(GO) test -race ./...

# Everything that must pass before a release; it takes about 12 minutes.
check:
	@scripts/check

# Fuzzes every target of the package; go test takes one at a time. The limit on
# minimizing is there because the coverage of a server with several goroutines
# varies: by default, most of the time would go into minimizing in vain.
fuzz:
	@set -e; list="$$($(GO) test -list '^Fuzz' $(FUZZPKG))"; \
	targets="$$(echo "$$list" | grep '^Fuzz')" || { \
		echo "error: no fuzz targets in $(FUZZPKG)" >&2; \
		exit 1; \
	}; \
	for t in $$targets; do \
		echo "fuzzing $$t for $(FUZZTIME)"; \
		$(GO) test -run '^$$' -fuzz "^$$t\$$" -fuzztime $(FUZZTIME) -fuzzminimizetime 10x $(FUZZPKG); \
	done

generate:
	$(GO) generate ./...

# Regenerates, then fails if a generated file differs from what is committed
# (modified, or not committed at all), or if git cannot tell.
check-generated: generate
	@status="$$(git status --porcelain -- $(GENERATED))" || { \
		echo "error: git status failed; check-generated needs a git checkout" >&2; \
		exit 1; \
	}; \
	if [ -n "$$status" ]; then \
		echo "error: generated files differ from the committed ones; run 'make generate' and commit:" >&2; \
		echo "$$status" >&2; \
		exit 1; \
	fi

# Replaces every signed test vector with ones signed by new throwaway keys.
# Not part of "generate": the output is random by design.
vectors:
	$(GO) run ./internal/tools/genvectors

# The acceptance tool for issuer bundles (docs/contracts/handoff.md). It is
# not part of the release binaries.
checkbundle: check-version
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/checkbundle$(GOEXE) ./internal/tools/checkbundle

cross: check-version
	@mkdir -p dist
	@set -e; for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; ext=""; \
		if [ "$$os" = "windows" ]; then ext=".exe"; fi; \
		out="dist/remotecc_$${os}_$${arch}$${ext}"; \
		echo "building $$out"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o "$$out" ./cmd/remotecc; \
	done

# The other files of a release: SHA256SUMS and install.sh, which pins VERSION and
# the sums of the macOS builds in DIST ("make cross" makes them).
DIST ?= dist
installer: check-version
	@cd "$(DIST)" && shasum -a 256 remotecc_darwin_amd64 remotecc_darwin_arm64 > SHA256SUMS
	@sum() { awk -v f="remotecc_darwin_$$1" '$$2 == f { print $$1 }' "$(DIST)/SHA256SUMS"; }; \
		sed -e 's/@VERSION@/$(VERSION)/g' -e "s/@SUM_AMD64@/$$(sum amd64)/" -e "s/@SUM_ARM64@/$$(sum arm64)/" \
			install.sh.in > "$(DIST)/install.sh"

clean:
	rm -rf bin dist
