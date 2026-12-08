package core

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// leaveGarbage leaves n bytes the runtime took from the OS and nobody uses.
func leaveGarbage(n int) {
	b := make([]byte, n)
	runtime.KeepAlive(b)
}

func TestMemoryReturnLoopHandsMemoryBack(t *testing.T) {
	l := startMemoryReturn(20 * time.Millisecond)
	defer l.stop()

	leaveGarbage(64 << 20)
	before := ReadMemorySnapshot().RetainedBytes

	// No explicit FreeMemory call: the loop must do it on its own.
	deadline := time.Now().Add(2 * time.Second)
	for ReadMemorySnapshot().RetainedBytes > before-48<<20 {
		if time.Now().After(deadline) {
			t.Fatalf("retained %d MB before, %d MB 2 s later; want 48+ MB handed back",
				before>>20, ReadMemorySnapshot().RetainedBytes>>20)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestStartMemoryReturnRunsOneLoop(t *testing.T) {
	t.Cleanup(StopMemoryReturn)

	StartMemoryReturn()
	first := memReturn
	if first == nil {
		t.Fatal("memory return loop not started")
	}
	StartMemoryReturn()
	if memReturn != first {
		t.Error("second StartMemoryReturn replaced the running loop")
	}

	StopMemoryReturn()
	if memReturn != nil {
		t.Error("memory return loop still set after StopMemoryReturn")
	}
	StopMemoryReturn() // nothing running: must not panic
}

func TestMemoryReturnSkipsBelowWatermark(t *testing.T) {
	origWatermark := memReturnMinRetainedBytes
	origFree := memReturnFreeFn
	t.Cleanup(func() {
		memReturnMinRetainedBytes = origWatermark
		memReturnFreeFn = origFree
	})

	var calls atomic.Int32
	memReturnFreeFn = func() { calls.Add(1) }
	// Set watermark absurdly high so retained is always below it.
	memReturnMinRetainedBytes = 1 << 50

	l := startMemoryReturn(15 * time.Millisecond)
	time.Sleep(80 * time.Millisecond)
	l.stop()
	if got := calls.Load(); got != 0 {
		t.Errorf("FreeMemory ran %d times while retained < watermark, want 0", got)
	}
}

func TestFreeMemoryAsyncCoalescesConcurrentCalls(t *testing.T) {
	orig := freeMemorySyncFn
	t.Cleanup(func() { freeMemorySyncFn = orig })

	var running atomic.Int32
	var maxConcurrent atomic.Int32
	var total atomic.Int32
	freeMemorySyncFn = func(double bool) {
		cur := running.Add(1)
		for {
			prev := maxConcurrent.Load()
			if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		running.Add(-1)
		total.Add(1)
	}

	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			FreeMemoryAsync()
		}()
	}
	wg.Wait()
	// Wait for the coalesced worker to finish.
	deadline := time.Now().Add(2 * time.Second)
	for (total.Load() == 0 || running.Load() > 0) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if maxConcurrent.Load() > 1 {
		t.Errorf("max concurrent FreeMemoryAsync runs = %d, want 1 (single-flight)", maxConcurrent.Load())
	}
	if total.Load() > 2 {
		t.Errorf("total FreeMemoryAsync runs = %d for 10 simultaneous calls, want <= 2 (coalesced)", total.Load())
	}
}
