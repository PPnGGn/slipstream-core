# Changes to this copy of github.com/tailscale/wf

This is `github.com/tailscale/wf` at `v0.0.0-20240214030419-6fbb0a674ee6`
(BSD-3-Clause, see LICENSE), without the code generators, the tool-dependency
file and the library's own test. It replaces the original through the `replace`
line in `../../go.mod`.

## 1. `malloc.go`: align every block of the arena

**Symptom.** The service died while adding its first firewall rule, with
`fatal error: bulkBarrierPreWrite: unaligned arguments`, in
`wf.toFilter0` (`compose.go`, the line `*ret = fwpmFilter0{...}`).

**Cause.** The arena hands out memory from the C heap, one block after another,
and did not round the length of a block. A string or a byte blob of odd length
left the next block (the `fwpmFilter0` struct) at an address that is not a
multiple of 8. Go stores a struct that holds pointers with a write barrier, and
while the garbage collector is marking, the barrier throws on a destination that
is not aligned to a pointer. So it happens only when a collection is running at
that moment, which is often in a service that has xray inside it.

**Change.** `Alloc` rounds the length up to the size of a pointer. Test:
`malloc_test.go` (`TestArenaAlignsEveryBlock` fails without the change).

**To drop this copy:** when upstream fixes the allocator (or a newer Go makes
the write barrier accept the case) and merges patches #2 and #3 below, delete
`third_party/wf`, remove the `replace` line from `go.mod` and run `go mod tidy`.

## 2. `compose.go`: fix `toUint16` slice length (`len(n)` instead of `len(s)`)

**Cause.** `toUint16` allocated `2 * len(n)` bytes for the NUL-terminated UTF-16
slice `n := windows.StringToUTF16(s)`, then constructed the destination slice
header with `Len = len(s)` / `Cap = len(s)` (UTF-8 byte length). For ASCII that
omitted the trailing NUL copy (relying on zero-initialized arena memory), and
for multi-byte UTF-8 strings `len(s) > len(n)` created an out-of-bounds slice
header past the allocated block.

**Change.** Set `sh.Cap = len(n)` and `sh.Len = len(n)`. Test:
`parse_compose_test.go` (`TestToUint16UTF8AndNullTerminator`).

## 3. `parse.go`: nil and bounds guards on WFP API responses

**Cause.** `sess.Rules()` enumerates all WFP filters on the host (including
third-party filters). `parseSecurityDescriptor` indexed `&bb[0]` without
checking `len(bb) >= 20`, and `parseSID`, `parseV4AddrAndMask`,
`parseV6AddrAndMask`, `parseRange0`, `EffectiveWeight`, and `fromCondition0`
dereferenced C pointers or constructed unsafe slices without nil/length checks.

**Change.** Added nil/length validation in `parse.go` (`len(bb) < 20`,
`maxFilterConditions`, nil pointer checks). Test: `parse_compose_test.go`
(`TestParseSecurityDescriptorRejectsEmptyOrShortBlob`,
`TestParseHelpersRejectNilPointers`).
