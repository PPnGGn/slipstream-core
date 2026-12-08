package core

import (
	"sync"
	"time"
)

var (
	memReturnMu sync.Mutex
	memReturn   *loop

	// memReturnMinRetainedBytes skips the periodic STW GC when Go's retained
	// footprint is already modest (avoids 30 idle wakeups/hr on battery).
	// Declared as vars so unit tests can adjust watermark / hook FreeMemory.
	memReturnMinRetainedBytes int64 = 14 << 20
	memReturnFreeFn                 = FreeMemory
)

func maybeReturnMemory() {
	if memReturnMinRetainedBytes > 0 && ReadMemorySnapshot().RetainedBytes < memReturnMinRetainedBytes {
		return
	}
	memReturnFreeFn()
}

// startMemoryReturn runs maybeReturnMemory every interval.
func startMemoryReturn(interval time.Duration) *loop {
	return startLoop(interval, maybeReturnMemory)
}

// StartMemoryReturn runs a GC and hands free memory back to the OS every
// 2 minutes until StopMemoryReturn. Without it, what a stopped session leaves
// behind waits for the next GC — and after a switch from a heavy config the
// GC threshold stays high, so on a light one that GC may not come for
// minutes while the monitor shows the old level. Cost measured on a phone:
// one GC per 2 minutes, about 0.1% of the core's CPU.
func StartMemoryReturn() {
	memReturnMu.Lock()
	defer memReturnMu.Unlock()
	if memReturn != nil {
		return
	}
	memReturn = startMemoryReturn(2 * time.Minute)
}

// StopMemoryReturn stops the loop; safe to call when none is running.
func StopMemoryReturn() {
	memReturnMu.Lock()
	defer memReturnMu.Unlock()
	if memReturn == nil {
		return
	}
	memReturn.stop()
	memReturn = nil
}
