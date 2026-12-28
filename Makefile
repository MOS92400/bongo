.PHONY: all build dist loadtest-bundle storage-report bench bench-compare soak generate test test-race test-integration test-e2e test-upgrade test-all fmt fmt-check lint check-image-pins sec clean run dev ui-test ui-test-headed ui-test-setup ui-shots validate seed config-doc

BINARY     := bongo
IMPORT_BIN := bongo-import
BUILD_DIR  := bin
SEC_GOCACHE ?= /tmp/bongo-cache-security
VERSION_PKG := github.com/bongo-project/bongo/internal/version
BUILD_VERSION ?= $(shell git describe --tags --exact-match 2>/dev/null || echo dev)
BUILD_COMMIT ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
BUILD_LDFLAGS := -X $(VERSION_PKG).Version=$(BUILD_VERSION) -X $(VERSION_PKG).Commit=$(BUILD_COMMIT) -X $(VERSION_PKG).Date=$(BUILD_DATE)

all: generate build

## Build targets

build: generate
	@mkdir -p $(BUILD_DIR)
	go build -ldflags "$(BUILD_LDFLAGS)" -o $(BUILD_DIR)/$(BINARY) ./cmd/bongo
	go build -ldflags "$(BUILD_LDFLAGS)" -o $(BUILD_DIR)/$(IMPORT_BIN) ./cmd/bongo-import
	go build -ldflags "$(BUILD_LDFLAGS)" -o $(BUILD_DIR)/bongo-update ./cmd/bongo-update

## dist builds shareable standalone binary release zips under dist/:
## server zips for linux amd64 + arm64, and bongo-import zips for linux, macOS and
## windows on amd64 + arm64. Override with: make dist PLATFORMS="linux/amd64"
## IMPORT_PLATFORMS="darwin/arm64" (either may be empty).
dist:
	scripts/package-release.sh

## loadtest-bundle builds dist/bongo-loadtest-VERSION-linux-ARCH.zip: the release
## binary, loadgen and the scripts to run docs/load-testing.md on two VMs.
## Usage: make loadtest-bundle VERSION=v0.15.14 [ARCH=amd64]
loadtest-bundle:
	@test -n "$(VERSION)" || { echo "usage: make loadtest-bundle VERSION=vX.Y.Z [ARCH=amd64]"; exit 2; }
	scripts/loadtest-bundle/build.sh $(VERSION) $(or $(ARCH),amd64)

## storage-report measures where the disk goes (docs/storage.md): it loads scratch
## data directories with the bulk loader and writes a JSON report and a summary.
## Usage: make storage-report [SCALE=quick|full] [OUT=storage-report.json]
## The full scale writes several gigabytes and takes a long time.
storage-report:
	go run ./scripts/loadgen storage --target-allow 127.0.0.1 --test-domain bongo.test --storage-scale $(or $(SCALE),quick) --storage-out $(or $(OUT),storage-report.json)

## bench runs the fixed baseline benchmark (docs/performance.md) against a build
## of the server on this machine and writes a JSON report and a summary beside it.
## Usage: make bench [BONGO=bin/bongo] [OUT=bench-report.json] [RUNS=2] [LABEL=dev]
## Without BONGO it builds bin/bongo first. The scratch data goes to a new
## directory under $$TMPDIR and is removed afterwards. Exit 5 means the runs do
## not agree within 10% on every figure; the report says which.
bench:
	@if [ -z "$(BONGO)" ]; then $(MAKE) build; fi
	@dir=$$(mktemp -d "$${TMPDIR:-/tmp}/bongo-bench.XXXXXX") && \
	go run ./scripts/loadgen bench --target-allow 127.0.0.1 --test-domain bongo.test \
		--bench-bongo-bin $(or $(BONGO),$(BUILD_DIR)/$(BINARY)) --bench-dir $$dir \
		--bench-label $(or $(LABEL),$(BUILD_VERSION)) --bench-commit $(BUILD_COMMIT) \
		--bench-runs $(or $(RUNS),2) --bench-out $(or $(OUT),bench-report.json); \
	rc=$$?; rm -rf $$dir; exit $$rc

## bench-compare checks a benchmark report against a baseline: it fails (exit 5)
## when any figure is worse by more than 10%, or missing.
## Usage: make bench-compare A=baseline.json B=candidate.json
bench-compare:
	@test -n "$(A)" -a -n "$(B)" || { echo "usage: make bench-compare A=baseline.json B=candidate.json"; exit 2; }
	go run ./scripts/loadgen report-compare --target-allow 127.0.0.1 --test-domain bongo.test \
		--report-compare-baseline $(A) --report-compare-candidate $(B) --report-compare-gate regression

## soak checks that disk use stays bounded under deletes, moves and expunges
## (docs/storage.md, "Storage stays bounded"). It builds a server with the
## soakhooks tag (a shorter blob GC interval; never part of a release), seeds the
## plan, runs the rounds and writes a JSON report and a Markdown summary.
## Usage: make soak [SCALE=quick|medium] [OUT=soak-report.json] [ROUNDS=5] [SOAKFLAGS="--soak-raft-threshold 0 --soak-raft-trailing 0"]
## Quick is 20 accounts x 25 messages; medium is 40 x 100.
soak: generate
	@dir=$$(mktemp -d "$${TMPDIR:-/tmp}/bongo-soak.XXXXXX") && \
	go build -tags soakhooks -ldflags "$(BUILD_LDFLAGS)" -o $$dir/bongo-soak ./cmd/bongo && \
	go run ./scripts/loadgen soak --target-allow 127.0.0.1 --test-domain bongo.test \
		--soak-bongo-bin $$dir/bongo-soak --soak-dir $$dir/work \
		--soak-label $(or $(LABEL),$(BUILD_VERSION)) --soak-commit $(BUILD_COMMIT) \
		--soak-rounds $(or $(ROUNDS),5) $(SOAKFLAGS) \
		$(if $(filter medium,$(SCALE)),--users 40 --messages-per-user 100,) \
		--soak-out $(abspath $(or $(OUT),soak-report.json)); \
	rc=$$?; rm -rf $$dir; exit $$rc

generate:
	go run ./scripts/gen-geometry
	@touch internal/web/templates/*.templ
	templ generate

## Test targets

## NOTE: the integration suite is behind `//go:build integration`, so a plain
## `go test ./...` SKIPS IT ENTIRELY AND SAYS NOTHING. That is how a broken
## integration suite stayed red in CI for a month while local runs looked green.
## `test` remains the fast inner-loop target; use `test-all` before pushing.

test:
	go test ./...

## An explicit -timeout rather than Go's 10 minute default: internal/web/handlers
## alone takes minutes under -race, and a loaded machine or a slower CI runner
## multiplies that. 20m leaves headroom without hiding a genuine hang.
test-race:
	go test -race -timeout 20m ./...

test-cover:
	go test -race -cover -timeout 20m ./...

## The integration suite only. Slower (~6 min) and starts real servers.
test-integration:
	go test -race -tags=integration -timeout 800s -skip '^TestUpgradeFromV017$$' ./test/integration/...

## Starts dev servers in process and walks through the web UI over HTTP (~20 s).
test-e2e:
	go test -race -tags=e2e -timeout 5m ./test/e2e/...

## test-upgrade builds v0.17.0 from its tag (may download its Go toolchain), runs it
## on a seeded data directory and upgrades it in place (docs/compatibility.md).
test-upgrade:
	go test -race -tags=integration -timeout 10m -run '^(TestUpgradeFromV017|TestUpgradeMarkerListIsComplete)$$' ./test/integration/...

## Everything CI runs, in CI's order. Use this before pushing.
test-all: fmt-check test-race test-integration test-e2e test-upgrade
	@echo "test-all: unit + integration + e2e passed, formatting clean"

## Quality targets

fmt:
	gofmt -w $(shell gofmt -l . | grep -v '^vendor/')

## Fails when any file is unformatted. golangci-lint does not check gofmt here,
## so without this the formatting drifts silently.
fmt-check:
	@unformatted=$$(gofmt -l . | grep -v '^vendor/' || true); \
	if [ -n "$$unformatted" ]; then \
		echo "These files are not gofmt-clean:"; \
		echo "$$unformatted"; \
		echo "Run: make fmt"; \
		exit 1; \
	fi
	@echo "fmt-check: all files gofmt-clean"

lint:
	golangci-lint run

check-image-pins:
	go run ./scripts/checkimagepins deploy/docker-compose.yml

# Regenerate docs/configuration.md from the Config structs (internal/config/reference_test.go).
config-doc:
	go test ./internal/config -run TestConfigReference -update-config-doc

sec:
	GOCACHE=$(SEC_GOCACHE) govulncheck ./...
	GOCACHE=$(SEC_GOCACHE) gosec -quiet -exclude-generated -severity=medium ./...

## Run targets

run: build
	$(BUILD_DIR)/$(BINARY) serve --dev

dev: build
	@echo "Starting dev server..."
	@$(BUILD_DIR)/$(BINARY) serve --dev --plain-http & \
	SERVER_PID=$$!; \
	trap "kill $$SERVER_PID 2>/dev/null; exit" INT TERM EXIT; \
	sleep 3; \
	echo "Running validate-server..."; \
	go run ./scripts/validate-server/... --plain-http; \
	echo "Seeding test data..."; \
	go run ./scripts/validate-server/... --plain-http --seed-only; \
	echo "Dev server ready at http://localhost:8080 (PID $$SERVER_PID)"; \
	wait $$SERVER_PID

## UI test targets

ui-test:
	go run ./scripts/ui-test/... --plain-http

ui-test-headed:
	go run ./scripts/ui-test/... --plain-http --headed --slow 300

ui-test-setup: build
	$(BUILD_DIR)/$(BINARY) serve --dev &
	sleep 3
	go run ./scripts/validate-server/... --plain-http
	go run ./scripts/validate-server/... --plain-http --seed-only

# Visual verification harness: builds into a temp dir, starts a dev server on
# free ports, seeds it, and screenshots routes across the visual/a11y matrix.
# Not part of test-all or CI. OUT must be outside the repository.
#   make ui-shots OUT=~/shots
# Any failure (UI findings or a setup error) surfaces as make's exit status 2
# (go run collapses the program's 1 and 2 to 1); the program's own 0/1/2 codes
# are only visible via go run ./scripts/ui-shots.
ui-shots:
	go run ./scripts/ui-shots $(if $(OUT),-out $(OUT))

validate:
	go run ./scripts/validate-server/... --plain-http

seed:
	go run ./scripts/validate-server/... --plain-http --seed-only

## Clean

clean:
	rm -rf $(BUILD_DIR)
