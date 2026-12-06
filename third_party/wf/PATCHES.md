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
the write barrier accept the case), delete `third_party/wf`, remove the
`replace` line from `go.mod` and run `go mod tidy`.

## 2. `firewall.go`: `RulesByProvider`

**Why.** The persistent guard of the Windows service owns one provider and has
to find, reuse or delete its own rules after a crash, without reading and
parsing every filter of the system.

**Change.** A `RulesByProvider` that is `Rules` with the enumeration template
narrowed by the provider key. The WFP API supports it directly; the original
library only exposed the unfiltered enumeration.
