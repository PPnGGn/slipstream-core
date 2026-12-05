// Copyright (c) 2021 The Inet.Af AUTHORS. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build windows

package wf

import (
	"runtime"
	"testing"
	"unsafe"
)

// Slipstream patch (see PATCHES.md): every block the arena hands out must be
// aligned to a pointer. The arena holds structs that contain pointers, and
// the Go compiler stores them with a write barrier; with the garbage
// collector marking, the barrier throws "bulkBarrierPreWrite: unaligned
// arguments" for a destination that is not pointer-aligned, which killed the
// service in the middle of adding the first firewall rule.
func TestArenaAlignsEveryBlock(t *testing.T) {
	var a arena
	defer a.Dispose()

	// Odd sizes first, as strings and byte blobs make them, then the
	// structs the filters are made of.
	for _, n := range []uintptr{1, 3, 5, 7, 13, 2, 9} {
		if p := uintptr(a.Alloc(n)); p%unsafe.Sizeof(uintptr(0)) != 0 {
			t.Fatalf("Alloc(%d) = %#x, not aligned to a pointer", n, p)
		}
	}
	for i := 0; i < 50; i++ {
		_ = a.Alloc(5) // an odd block before every struct
		p := uintptr(a.Alloc(unsafe.Sizeof(fwpmFilter0{})))
		if p%unsafe.Sizeof(uintptr(0)) != 0 {
			t.Fatalf("a filter at %#x is not aligned to a pointer", p)
		}
	}
}

// The way it broke: build filters while the collector runs. Before the patch
// this could die with a fatal error (not a test failure) when a build met a
// collection at the wrong moment. It did not fail on the unpatched copy in
// five tries on the machine where the service crashed (the timing has to be
// exact), so it is a check that nothing got worse, and the test above is the
// proof of the cause.
func TestToFilterSurvivesTheCollector(t *testing.T) {
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				runtime.GC()
			}
		}
	}()
	defer func() { close(stop); <-done }()

	lt := layerTypes{LayerALEAuthConnectV4: fieldTypes{
		FieldIPRemotePort: typeUint16,
		FieldIPProtocol:   typeUint8,
	}}
	for i := 0; i < 2000; i++ {
		var a arena
		r := &Rule{
			ID:     RuleID{Data1: uint32(i)},
			Name:   "odd name x", // an odd length
			Layer:  LayerALEAuthConnectV4,
			Action: ActionBlock,
			Conditions: []*Match{
				{Field: FieldIPRemotePort, Op: MatchTypeEqual, Value: uint16(53)},
				{Field: FieldIPProtocol, Op: MatchTypeEqual, Value: IPProtoUDP},
			},
		}
		if _, err := toFilter0(&a, r, lt); err != nil {
			t.Fatal(err)
		}
		a.Dispose()
	}
}
