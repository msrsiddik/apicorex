package protection

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBulkhead_CapsConcurrency(t *testing.T) {
	bh := NewBulkhead(2)
	const id = "p1"

	if err := bh.Acquire(id); err != nil {
		t.Fatalf("slot 1 should be free: %v", err)
	}
	if err := bh.Acquire(id); err != nil {
		t.Fatalf("slot 2 should be free: %v", err)
	}
	if err := bh.Acquire(id); !errors.Is(err, ErrBulkheadFull) {
		t.Fatalf("slot 3 should be rejected, got %v", err)
	}
}

func TestBulkhead_ReleaseFreesSlot(t *testing.T) {
	bh := NewBulkhead(1)
	const id = "p1"

	bh.Acquire(id) //nolint:errcheck
	if err := bh.Acquire(id); !errors.Is(err, ErrBulkheadFull) {
		t.Fatalf("expected full, got %v", err)
	}
	bh.Release(id)
	if err := bh.Acquire(id); err != nil {
		t.Fatalf("after release a slot should be free, got %v", err)
	}
}

func TestBulkhead_PerPluginIsolation(t *testing.T) {
	bh := NewBulkhead(1)
	bh.Acquire("p1") //nolint:errcheck

	if err := bh.Acquire("p2"); err != nil {
		t.Fatalf("p2 has its own limit, got %v", err)
	}
}

// waiting is how many stand in line at p1.
func waiting(b *Bulkhead) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.lines["p1"])
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("never: %s", what)
		}
	}
}

func TestBulkhead_FirstInLineIsServedFirst(t *testing.T) {
	bh := NewBulkhead(3)
	for range 3 {
		if err := bh.AcquireWithin(t.Context(), "p1", 0); err != nil {
			t.Fatal(err)
		}
	}
	served := make(chan int, 3)
	for i := range 3 {
		go func() {
			if bh.AcquireWithin(context.Background(), "p1", time.Minute) == nil {
				served <- i
			}
		}()
		until(t, "in line", func() bool { return waiting(bh) == i+1 })
	}
	// The line is as long as the limit.
	if err := bh.AcquireWithin(t.Context(), "p1", time.Minute); !errors.Is(err, ErrBulkheadFull) {
		t.Fatalf("a fourth in line: %v", err)
	}
	for i := range 3 {
		bh.Release("p1")
		if got := <-served; got != i {
			t.Errorf("served %d, want %d", got, i)
		}
		if n := bh.Active("p1"); n != 3 {
			t.Errorf("%d active, want 3", n)
		}
	}
	for range 3 {
		bh.Release("p1")
	}
	if n := bh.Active("p1"); n != 0 || waiting(bh) != 0 {
		t.Errorf("at the end: %d active, %d waiting", n, waiting(bh))
	}
}

func TestBulkhead_GivingUpLeavesTheLine(t *testing.T) {
	bh := NewBulkhead(1)
	bh.Acquire("p1") //nolint:errcheck
	start := time.Now()
	if err := bh.AcquireWithin(t.Context(), "p1", 30*time.Millisecond); !errors.Is(err, ErrBulkheadFull) || time.Since(start) < 30*time.Millisecond {
		t.Errorf("out of time: %v after %v", err, time.Since(start))
	}
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		until(t, "in line", func() bool { return waiting(bh) == 1 })
		cancel()
	}()
	if err := bh.AcquireWithin(ctx, "p1", time.Minute); !errors.Is(err, ErrBulkheadFull) {
		t.Errorf("caller gone: %v", err)
	}
	if n := waiting(bh); n != 0 {
		t.Errorf("%d still in line", n)
	}
	// Nobody who left was given the slot.
	bh.Release("p1")
	if n := bh.Active("p1"); n != 0 {
		t.Errorf("%d active", n)
	}
}

func TestBulkhead_HigherLimitCallsTheLine(t *testing.T) {
	for name, raise := range map[string]func(*Bulkhead){
		"configured": func(b *Bulkhead) { b.Configure("p1", 2) },
		"forgotten":  func(b *Bulkhead) { b.Forget("p1") },
	} {
		bh := NewBulkhead(2)
		bh.Configure("p1", 1)
		bh.Acquire("p1") //nolint:errcheck
		in := make(chan error, 1)
		go func() { in <- bh.AcquireWithin(context.Background(), "p1", time.Minute) }()
		until(t, "in line", func() bool { return waiting(bh) == 1 })
		raise(bh)
		if err := <-in; err != nil || bh.Active("p1") != 2 {
			t.Errorf("%s: %v, %d active", name, err, bh.Active("p1"))
		}
	}
}

// However they come, wait, give up and leave, no more than the limit are in,
// and in the end no slot is lost or left over.
func TestBulkhead_NoSlotLostOrMade(t *testing.T) {
	const limit = 4
	bh := NewBulkhead(limit)
	var in, most atomic.Int64
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for k := range 400 {
				ctx, cancel := context.WithTimeout(context.Background(), time.Duration((i*k)%300)*time.Microsecond)
				if bh.AcquireWithin(ctx, "p1", time.Duration(k%5)*100*time.Microsecond) == nil {
					n := in.Add(1)
					for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
					}
					time.Sleep(time.Duration(k%3) * 50 * time.Microsecond)
					in.Add(-1)
					bh.Release("p1")
				}
				cancel()
			}
		})
	}
	wg.Wait()
	if most.Load() > limit || bh.Active("p1") != 0 || waiting(bh) != 0 {
		t.Errorf("at most %d in, %d active and %d waiting at the end", most.Load(), bh.Active("p1"), waiting(bh))
	}
}
