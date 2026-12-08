# slipstream-core

The tunnel core of the Slipstream VPN client: [xray-core](https://github.com/XTLS/Xray-core)
for the protocols and routing, [tun2socks](https://github.com/xjasonlyu/tun2socks) to
turn the device's IP packets into connections, bound to the apps with
[gomobile](https://pkg.go.dev/golang.org/x/mobile/cmd/gomobile).

```
core/      the code shared by the platforms: session, xray, tunnel, UDP relay, config hardening
android/   the Go package bound to Kotlin (AAR); the tunnel is a TUN file descriptor
ios/       the Go package bound to Swift (xcframework); the tunnel is a packet flow
desktop/   a placeholder, not bound
```

## Build

Requires Go (the version in `go.mod`; `GOTOOLCHAIN=auto` fetches it), `gomobile init`, the Android NDK for
Android and Xcode for iOS.

```
make bind-android   # ../slipstream/android/app/libs/slipstreamcore.aar
make bind-ios       # slipstreamcore-ios.xcframework (device and simulator)
make check          # what CI runs: gofmt, vet, go test -race, govulncheck, staticcheck
```

The bindings are stripped (`-s -w -trimpath`); `make bind-android ANDROID_TARGETS=android/arm64,android/arm`
leaves out the emulator ABIs. See the comments in the `Makefile` for the reasons and the measured sizes.

### The iOS framework: the AES instructions and the HTTP/2 buffers

Go cannot ask iOS which extensions the processor has, so for `GOOS=ios` it takes the AES, PMULL and SHA ones as
absent (`internal/cpu/cpu_arm64_other.go`) and the crypto packages run AES-GCM in software; for macOS it assumes
them, and on Android it reads them from the kernel. On an iPhone 14 during a speed test at about 100 Mbit/s the
software AES-GCM was 42% of the CPU time of the network extension (`gcm.openGeneric`, `ghashMul` and
`encryptBlockGeneric` in a Time Profiler recording). `MeasureAESGCM` of the `ios` package (debug builds; the `aes`
command of the sampler of the app) shows it without a profiler: 35 MB/s with the toolchain from the module cache,
2100 MB/s with the copy. Under the same load (three pages, the last the speed test of fast.com) the CPU time per
megabyte of traffic was 79 ms with the stock toolchain and 51 and 50 ms in two runs with the copy; the figures of
the other stock runs, with other mixes of traffic, were 98 and 135 ms. Memory did not change: the peak of the
footprint under that load is 45 to 49 MB either way.

The second thing is memory. The HTTP/2 client of `net/http` keeps a buffer for every stream that has a request
body, the size of `min(the frame size of the server, 512 KB)`. With XHTTP that is some 25 streams and 13 MB, 46% of
the live heap of the extension during a speed test (the profile is `writeRequestBody` through `sync.Pool`), and at
130 to 260 Mbit/s the extension was killed in 4 runs of 6 (it restarts, with the footprint at 48 to 49 MB just
before; iOS leaves no log of it). Capped at 16 KB, the frame size every peer accepts and a sender may always use,
the same test did not kill it in 3 runs of 3, with 670 to 1000 MB moved in each. In a series without the cap, with
it, without, with (two speed tests each, on the AES change alone and on both), the extension was killed in 2 of 4
runs without it (one of them twice) and in 0 of 4 with it, the peak of the footprint was 35 to 48 MB without it and
26 to 39 MB with it, and the speed of the download did not fall (best second 346 to 416 Mbit/s with the cap, 320 to
378 without). The cap is one line of `net/http/internal/http2/transport.go`. A server that allows frames of 16 KB
only never had the problem.

The price is in the upload, in CPU, not in memory: through the HTTP/2 client over loopback a streaming upload ran at
1275 MB/s with the 16 KB cap and 1700 MB/s without (smaller frames, more of them), a difference a phone's network
never shows (tens of Mbit/s against 10 Gbit/s). A cap of 64 KB ran at 1710 to 1740 MB/s, the same as without, and
costs 25 streams x 64 KB = 1.6 MB instead of 0.4: on the iPhone it was not killed in 2 runs of 2 (peaks 42 and
34 MB, one more run moved no traffic). To use it, change `scratchNew` in `toolchain/toolchain.go` and the two tests
that name `16 << 10`; the pinned hash is of the file as Go ships it and stays.

`make bind-ios` therefore builds with a copy of the Go toolchain (`.toolchain/ios-go`, made once per version of Go,
not in git) in which the file of the processor says the extensions are there and the HTTP/2 client has the cap of
16 KB. `toolchain/` has the replacement, the line that changes, the hashes of the two files as Go ships them and the
code that makes the copy. Not an overlay, because go refuses to replace files in the module cache, where the
toolchain of `go.mod` lives; and not a flag set from our own `init`, because an AEAD that another package builds in
its `init` would be set up without the hardware tables and then used with them.

When a new Go ships another `cpu_arm64_other.go` or `net/http/internal/http2/transport.go` (it may detect the
extensions, or size the buffers, itself by then), `TestReplacementIsWrittenForTheFileGoShips` or
`TestScratchCapIsWrittenForTheFileGoShips` fails, and `make bind-ios` refuses the copy: see what changed, then pin
the new hash (`toolchain/original.sha256`, `toolchain/scratch.sha256`) or drop the change. The test
`TestStreamsWithABodyCostLittleInTheCopy` opens 20 streams with a body in the stock toolchain and in the copy and
compares the live heap: 10.9 MB against 0.7 MB. On Go 1.27+ with `golang.org/x/net` >= v0.62,
`golang.org/x/net/http2.Transport` (used by xray-core's XHTTP `splithttp` transport) delegates to `net/http`'s internal
HTTP/2 client (`transport_wrap.go`), so the same 16 KB cap protects XHTTP H2 as well — pinned empirically by
`TestXNetHTTP2StreamsWithABodyCostLittleInTheCopy`.

The commit of the core is stamped into the binary (`-X`, from `git rev-parse`, with `-dirty` after it when the tree
has uncommitted changes) and `BuildCommit()` returns it, next to `Version()` for the xray inside: put both in a bug
report. A build without the stamp (`go build`, `go test`) says `unknown`.

## How the apps use it

One session at a time: xray, the tunnel stack on top of it and the memory helpers. Three calls cover it, on each
platform:

| | Android (`package android`) | iOS (`package ios`) |
|---|---|---|
| start | `Start(configJson, fd, assetDir, httpSocket)` | `Start(configJson, flow, assetDir)` |
| stop | `Stop()` | `Stop()` |
| device | the TUN file descriptor `fd` | a `PacketFlow` (`ReadPacket`, `WritePacket`) |

What to rely on:

- **Threads.** `Start` blocks for as long as it takes to build the config (seconds with large geo data) and does
  not belong on the main thread. `Start` and `Stop` hold one lock: a `Stop` that arrives during a `Start` waits
  for it and then stops what it started. `Stop` is safe at any time and any number of times.
- **Failure.** A failed `Start` leaves nothing running. A `Start` while a session runs is refused.
- **The TUN descriptor (Android).** `Start` owns `fd` from the call on and closes it when it fails; the app
  detaches it from its `ParcelFileDescriptor` and must not close it either way.
- **The packet flow (iOS).** `ReadPacket` blocks and returns an error only when the flow is closed; the
  extension wakes it before `Stop`. Empty and oversize packets are skipped.
- **Config.** `configJson` is an xray config. What the core takes from it is described below.
- **Counters.** `QueryTraffic` counts the outbound tagged `proxy`. The core switches the counters on itself
  (`stats` and `policy.system.statsOutbound*`, whatever the config says); only the tag is the config's job, and
  the core logs a warning at the start when no outbound has it, since the counters would stay at zero.
- **Logs.** `SetHandler` receives the core's lines, from one goroutine of the core and in order, through a queue
  (never from the goroutines that carry traffic; when the handler falls far behind, new lines are dropped and the
  loss is reported). Release builds log warnings and errors only, with the addresses in them replaced by
  `<addr>`; `SetVerboseLogs(true)` (debug builds, before `Start`) adds the info lines and keeps the addresses.
- **Memory.** `QueryMemory` is cheap and can be polled; `FreeMemory` runs a GC and gives pages back, off the main
  thread. On iOS the extension lives under a limit of about 50 MB, see below.
- **No listening ports.** A session opens no TCP port, not even on loopback: the loopback is shared by every app on
  the phone, and a port that answers a probe (SOCKS `05 ff`, HTTP `407`) gives the client away whatever the
  password. The tunnel reaches xray inside the process (`core/bridge.go`).
- **Tunnel network.** `NewTunnelNetwork()` draws the addresses of the virtual interface for the session: a random
  /24 of 10.0.0.0/8 for the device and for the DNS address, a random unique local /64 for IPv6. Call it for every
  session and give the interface what it returns; fixed addresses are what an app that reads the interfaces of
  the phone could look for. The MTU in it is the core's (1500) and must be used as it is: a smaller one makes the
  system refuse the larger packets the stack hands back, a larger one makes the stack cut the system's.
- **Local proxy (Android).** The app is kept out of the tunnel, so its own requests need a proxy. `httpSocket`, a
  path the app can write to (short: about 100 bytes at most), makes the core serve an HTTP proxy on that Unix
  socket; `LocalHTTPProxy()` returns an object whose methods `Socket()`, `User()` and `Pass()` give the socket and
  the credentials of the session (Kotlin: `socket()`, `user()`, `pass()`). Pass an empty path for none. Its text
  (`toString`, `%v` and every other format) names the socket and hides the credentials, but the password still must
  not be logged by the app. A socket file left behind by a killed process is replaced.
- **Debug commands.** `SetGCTuning`, `SetUDPTimeout`, `WriteHeapProfile`, `WriteGoroutineDump` refuse to run unless
  `SetVerboseLogs(true)` was called, i.e. in release builds.

The two packages are meant to expose the same API; a test (`ios/parity_test.go`) fails when they drift apart
anywhere but in the listed platform differences.

## The config of the provider is untrusted

Subscription providers send the xray config; the app passes it on as it is. `hardenConfig` (`core/localproxy.go`,
`core/sanitize.go`) is where it stops being trusted:

- the inbounds are replaced: by none, or, if the app asked for a socket, by one HTTP proxy on that Unix socket
  with a random password per session;
- only the top-level blocks `outbounds`, `routing`, `dns`, `policy`, `stats` and `fakedns` pass, in any
  spelling of the key (the allowlist is in `core/sanitize.go`, with the reason each other block is left out);
- inside the outbounds, `reverse` (the provider could make the phone dial out and then use it to reach the
  user's network) and the router port mapping of `finalmask` are removed.

The tests start a real xray with the hostile configs and check that nothing listens (the OS is asked what the
process listens on, `lsof`), nothing is written and the environment is untouched.

What the config still decides, on purpose: which servers the traffic goes to, and the routing rules, so a provider
can send some or all of it direct (a rule from the tunnel's traffic to `direct` leaves the VPN, and an app that
bypasses a country does exactly that). The core cannot tell such a rule of a provider from one the user wants,
and the provider is the one who carries the traffic anyway. DNS servers and policy levels are the provider's too.
What the core takes away is what would reach the phone or its network rather than the traffic: listeners, files,
the environment, the router.

When the user does not want that, the app puts a top-level `"forceProxy": true` in the config before handing it
over. `hardenConfig` then sends every rule that names a direct (`freedom`) outbound, and every balancer that
could select one, to the proxy outbound, makes the proxy the first outbound (the default route), and refuses the
config when it has no proxy at all. The opt-in is off by default and overrides the bypass rules too: the core
cannot tell them from the provider's.

## Dependencies

xray-core and tun2socks are pinned to commits (pseudo-versions in `go.mod`), because the releases lag behind what
the client needs. The pin of xray-core must be the one of the rules repository, whose trimmed geo files are only
guaranteed to load in that version (`make check-xray-pin`, before a release). To move a pin: `go get`, `go mod
tidy`, `make check`, and a connect on a phone. The link flag `-checklinkname=0` applies to the whole binary:
xray's `anet` uses `//go:linkname` against the standard library, which Go refuses at link time otherwise (see the
`Makefile`), so a new Go release may need a new look at it.

## Memory on iOS

The Network Extension is killed above about 50 MB. What the core does about it: the UDP sessions relay with 8 KB
buffers (`core/udprelay.go`; tun2socks' own 64 KB per direction filled the extension under a browsing load), GC
at 20 percent growth, a loop that hands free memory back to the OS every two minutes, and an idle UDP session
that is let go after 15 s on iOS (`iosUDPTimeout`; 60 s on Android, where memory is not so scarce). It was
measured with a debug-only sampler in the app's extension, whose files are read through `devicectl`; the reasons
for each number are in the commit messages.

### What returns memory, and when

Four mechanisms look alike and are not one: each acts at a different moment, and each is cheap.

| Mechanism | When | Why |
|---|---|---|
| GC at 25 percent growth (Android), 20 (iOS) | all the time, set when the library loads | keeps the heap from growing to twice the live data between collections; no memory limit, as one below the live data of a heavy config keeps the GC running non-stop |
| `StartMemoryReturn`: GC and `FreeOSMemory` every 2 minutes | while a session runs | after a switch from a heavy config the GC threshold stays high, and on a light one the next GC may be minutes away; about 0.1% of the core's CPU |
| `Stop` runs `FreeMemoryAsync` (Android) / `FreeMemory2xAsync` (iOS) | when a session ends | the stopped session is garbage now; single-flight background GC (2× GC on iOS to flush `sync.Pool` victims) returns memory without blocking the main thread |
| `FreeMemory` from the app's `onTrimMemory` | when the system asks for memory | on Android only; the same call, in the background |

Take none of them out without measuring on a phone: they were measured as a set (iOS, steps of the memory work in the
commit history).

## Checks and CI

`make check` runs everything; `.github/workflows/ci.yml` runs it on every push, pull request and once a day (new
vulnerabilities appear without a change here). `make check-xray-pin` compares the xray-core pin with the one of the
rules repository (`RULES_DIR`, `../slipstream-georules` by default) before a release.

`make check` also ends with `make secrets`: this repository is public, and a downloaded subscription or a client
config is a set of working servers with live credentials. Committed once, it stays in the history, in every tag and
in every release source archive — deleting the file later does not remove it. Run `make hooks` once per clone to get
the same scan in `pre-commit`, and `make secrets-history` to audit what is already committed.
