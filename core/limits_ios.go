//go:build ios

package core

// Tighter per-session and config caps for the iOS Network Extension, which
// runs under a hard ~50 MB Jetsam memory ceiling.
//
// Declared as vars (not consts) so unit tests can lower limits without
// allocating megabytes or hundreds of sockets.
var (
	maxConfigBytes        = 4 << 20 // 4 MiB max provider JSON
	maxPolicyBufferSizeKB = 64      // cap provider policy.levels.*.bufferSize (preserves arm64 4 KB default when unset)
	maxFakeDNSPoolSize    = 4096    // cap fakedns poolSize
	maxUDPSessions        = 256     // ~6.4 MB worst-case UDP relay memory
)
