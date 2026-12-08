//go:build !ios

package core

// Safety caps for provider configs and concurrent UDP relay sessions on
// non-iOS platforms (Android, Windows, Linux, macOS).
//
// Declared as vars (not consts) so unit tests can lower limits without
// allocating megabytes or hundreds of sockets.
var (
	maxConfigBytes        = 8 << 20 // 8 MiB max provider JSON
	maxPolicyBufferSizeKB = 512     // cap provider policy.levels.*.bufferSize (preserves arm64 4 KB default when unset)
	maxFakeDNSPoolSize    = 65535   // cap fakedns poolSize
	maxUDPSessions        = 1024
)
