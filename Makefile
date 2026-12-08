# Rebuilds the gomobile bindings. There is now one bound package per OS
# (./android, ./ios) instead of a single shared ./mobile, because each
# platform's tunnel entry differs: Android drives tun2socks from a real TUN fd,
# while iOS has no fd and bridges NEPacketTunnelFlow through an
# io.ReadWriter (see core/tunnel.go). ./desktop is a stub, not bound.
#
# Requires: Go, `gomobile init` (golang.org/x/mobile/cmd/gomobile + gobind, see
# go.mod's `tool` directive), Android NDK for android, Xcode for ios.
#
# LDFLAGS: xray-core's NAT-traversal stack pulls github.com/wlynxg/anet, which
# uses //go:linkname against net.zoneCache. Go >= 1.23 rejects that at link time
# ("invalid reference to net.zoneCache") unless -checklinkname=0 is passed. The
# anet README documents this exact flag; no fork/replace needed.

#
# Size: -s -w drops the symbol table and DWARF (tracebacks and heap profiles keep
# their function names, Go reads them from its own tables), -trimpath drops the
# build machine's paths. Measured: libgojni.so for arm64 76.6 MB -> 38.0 MB, the
# iOS arm64 framework 86 MB -> 43 MB, and some 17000 paths of the build machine
# gone from the binary. For a build you want to debug with a native debugger,
# `make bind-android LDFLAGS=-checklinkname=0`.
#
# ANDROID_TARGETS: all four ABIs by default. x86 and x86_64 are only for
# emulators; `make bind-android ANDROID_TARGETS=android/arm64,android/arm`
# roughly halves the AAR.

# COMMIT is stamped into the binary (core.BuildCommit): the short hash of HEAD,
# with -dirty after it when the tree has uncommitted changes, "unknown" outside a
# git checkout. A bug report from a phone then names the source of the core.
COMMIT := $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)$(shell test -n "$$(git status --porcelain 2>/dev/null)" && echo -dirty)

AAR_OUT := ../slipstream/android/app/libs/slipstreamcore.aar
IOS_XCFRAMEWORK_OUT := slipstreamcore-ios.xcframework
LDFLAGS := -checklinkname=0 -s -w -X slipstream-core/core.buildCommit=$(COMMIT)
ANDROID_TARGETS := android

# The iOS framework is built with a copy of the Go toolchain in which one file is
# replaced (package toolchain says why: Go does not know iOS has the AES and SHA
# instructions and runs AES-GCM in software). `make ios-toolchain` makes the copy
# once per version of Go; it is not in git (.toolchain/).
IOS_GOROOT := $(CURDIR)/.toolchain/ios-go

.PHONY: bind bind-android bind-ios ios-toolchain build build-windows vet vet-windows tidy check check-fmt test vuln lint check-xray-pin secrets secrets-history secrets-test hooks

# The service of the Windows client: one exe, built from ./desktop. It works from
# any system (CGO_ENABLED=0, nothing of Windows is linked in). wintun.dll is not
# built here: the installer puts the signed one from wintun.net next to the exe.
# LDFLAGS is the same as for the phones: -checklinkname=0 for the NAT-traversal
# package of xray, -s -w and -trimpath for size and for the paths of this machine.
WINDOWS_OUT := bin/slipstream-service.exe

build-windows:
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -trimpath -o "$(WINDOWS_OUT)" ./desktop

# `make check` is what CI runs: formatting, vet, the tests under the race
# detector, known vulnerabilities reachable from our code, and staticcheck. The
# two analysers run from pinned versions through `go run`, so nothing has to be
# installed and a new release of either cannot turn the build red by itself.
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.9.0
STATICCHECK := honnef.co/go/tools/cmd/staticcheck@v0.8.2

check: check-fmt vet vet-windows test vuln lint secrets

# Not the copy of the Go toolchain in .toolchain/: it is Go's own source, and the
# directories that start with a dot are left out of ./... by the go tool already.
# Nor third_party/: copies of other people's packages, kept as they were written
# (third_party/wf/PATCHES.md lists what was changed).
check-fmt:
	@set -e; \
	files="$$(find . -name '*.go' -not -path './.toolchain/*' -not -path './third_party/*')"; \
	unformatted="$$(gofmt -l $$files)"; \
	if [ -n "$$unformatted" ]; then echo "gofmt needs to be run on:"; echo "$$unformatted"; exit 1; fi

test:
	go test -race ./...

vuln:
	go run $(GOVULNCHECK) ./...

lint:
	go run $(STATICCHECK) ./...

bind: bind-android bind-ios

bind-android:
	gomobile bind -ldflags="$(LDFLAGS)" -trimpath -target=$(ANDROID_TARGETS) -androidapi 21 -javapkg com.slipstream -o "$(AAR_OUT)" ./android

ios-toolchain:
	go run ./toolchain/cmd/iosgoroot -src "$$(go env GOROOT)" -dest "$(IOS_GOROOT)"

# iOS device + simulator slices.
# Works around a gomobile bug: the Info.plist it writes into each slice's
# .framework claims MinimumOSVersion=100.0 (not a real iOS version). Swift's
# `import` silently treats that as "incompatible with my deployment target"
# and reports "no such module" with no hint why, so patch it back to our
# actual deployment target (15.0, matches ios/Runner's IPHONEOS_DEPLOYMENT_TARGET).
#
# The Go of the copy (ios-toolchain) is first in PATH and GOROOT, and
# GOTOOLCHAIN=local keeps go from switching back to the one in the module cache;
# gomobile runs the `go` it finds.
bind-ios: ios-toolchain
	PATH="$(IOS_GOROOT)/bin:$$PATH" GOROOT="$(IOS_GOROOT)" GOTOOLCHAIN=local \
		gomobile bind -ldflags="$(LDFLAGS)" -trimpath -target=ios -o "$(IOS_XCFRAMEWORK_OUT)" ./ios
	@for plist in "$(IOS_XCFRAMEWORK_OUT)"/*/*.framework/Info.plist; do \
		plutil -replace MinimumOSVersion -string "15.0" "$$plist"; \
	done

build:
	go build ./...

vet:
	go vet ./...

# The files of the Windows service that carry //go:build windows are not seen by
# `go vet` on Linux. This looks at them anyway, so that a change that breaks
# them is caught here, before the Windows job (which also runs their tests).
vet-windows:
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./winvpn/ ./desktop/ ./core/
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet -composites=false github.com/tailscale/wf
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go test -c -o /dev/null github.com/tailscale/wf

tidy:
	go mod tidy

# The trimmed geosite.dat / geoip.dat that slipstream-georules publishes are only
# guaranteed to load in the xray-core version *this* module builds against.
# If the two go.mod files drift, slipstream-georules' geocheck still passes (it
# validates against its own pin) while the app hits a parse error at connect
# time. This asserts the pins match; run it in CI / before a release.
# Expects the slipstream-georules repo checked out next to this one; override
# with RULES_DIR=... if yours lives elsewhere.
RULES_DIR ?= ../slipstream-georules
check-xray-pin:
	@if [ ! -f "$(RULES_DIR)/go.mod" ]; then \
		echo "check-xray-pin: no go.mod in RULES_DIR=$(RULES_DIR)"; \
		echo "check out slipstream-georules next to this repo or pass RULES_DIR=<path>"; exit 1; \
	fi
	@here=$$(grep -E '^\s+github.com/xtls/xray-core ' go.mod | awk '{print $$2}'); \
	there=$$(grep -E '^\s+github.com/xtls/xray-core ' "$(RULES_DIR)/go.mod" | awk '{print $$2}'); \
	if [ -z "$$here" ] || [ -z "$$there" ]; then \
		echo "check-xray-pin: could not read the xray-core pin from one of the go.mod files"; exit 1; \
	fi; \
	if [ "$$here" != "$$there" ]; then \
		echo "check-xray-pin: MISMATCH"; \
		echo "  slipstream-core    : $$here"; \
		echo "  slipstream-georules: $$there"; \
		echo "bump both, or the trimmed .dat may not parse in the app."; exit 1; \
	fi; \
	echo "check-xray-pin: ok ($$here)"

# A downloaded subscription is a set of working servers with live credentials.
# Committed once, it stays in the history, in every tag and in every release
# source archive, and deleting the file later does not remove it. This is a
# public repository, so `check` (what CI runs) refuses one, and `make hooks`
# wires the same scan into git so it runs before every commit.
secrets:
	python3 tool/secrets_scan.py --tree

secrets-history:
	python3 tool/secrets_scan.py --history

secrets-test:
	python3 -m unittest discover -s tool/tests -p 'test_*.py'

hooks:
	git config core.hooksPath .githooks
	@echo "pre-commit hook enabled: .githooks/pre-commit"