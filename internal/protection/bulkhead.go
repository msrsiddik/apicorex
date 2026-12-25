package protection

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

var ErrBulkheadFull = errors.New("plugin at max concurrency")

// Bulkhead caps the number of concurrent in-flight requests per plugin so one
// slow plugin cannot exhaust the gateway. It is safe for concurrent use.
type Bulkhead struct {
	mu      sync.Mutex
	active  map[string]int
	maxConc int
	// limits holds a plugin's own limit, set when its routes are added.
	// A plugin without one uses maxConc.
	limits map[string]int
	// lines holds who waits for a slot, the first to come first.
	lines map[string][]chan struct{}
}

// NewBulkhead returns a Bulkhead allowing maxConcurrent in-flight requests per
// plugin.
func NewBulkhead(maxConcurrent int) *Bulkhead {
	return &Bulkhead{
		active:  make(map[string]int),
		maxConc: maxConcurrent,
		limits:  make(map[string]int),
		lines:   make(map[string][]chan struct{}),
	}
}

// Acquire reserves a concurrency slot for a plugin, returning ErrBulkheadFull if
// the plugin is already at its limit. A successful Acquire must be paired with a
// Release.
func (b *Bulkhead) Acquire(pluginID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.active[pluginID] >= b.limitFor(pluginID) {
		return ErrBulkheadFull
	}
	b.active[pluginID]++
	return nil
}

// AcquireWithin is Acquire that waits up to most for a slot, in line behind
// those already waiting. The line is as long as the plugin's limit; past that,
// or when ctx ends, the answer is ErrBulkheadFull.
//
// Slots come back within milliseconds unless the plugin is stuck, so a burst
// passes in a moment's wait. A stuck plugin still holds at most twice its
// limit, and refuses after most instead of at once.
func (b *Bulkhead) AcquireWithin(ctx context.Context, pluginID string, most time.Duration) error {
	b.mu.Lock()
	limit, line := b.limitFor(pluginID), b.lines[pluginID]
	if b.active[pluginID] < limit && len(line) == 0 {
		b.active[pluginID]++
		b.mu.Unlock()
		return nil
	}
	if len(line) >= limit || most <= 0 {
		b.mu.Unlock()
		return ErrBulkheadFull
	}
	turn := make(chan struct{})
	b.lines[pluginID] = append(line, turn)
	b.mu.Unlock()

	t := time.NewTimer(most)
	defer t.Stop()
	select {
	case <-turn:
		return nil
	case <-t.C:
	case <-ctx.Done():
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if i := slices.Index(b.lines[pluginID], turn); i >= 0 {
		b.lines[pluginID] = slices.Delete(b.lines[pluginID], i, i+1)
		return ErrBulkheadFull
	}
	return nil // the slot came at the last moment, and is held
}

// Release returns a previously acquired concurrency slot.
func (b *Bulkhead) Release(pluginID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.active[pluginID] > 0 {
		b.active[pluginID]--
	}
	b.callNext(pluginID)
}

// callNext gives free slots to the first in line; b.mu held.
func (b *Bulkhead) callNext(pluginID string) {
	for len(b.lines[pluginID]) > 0 && b.active[pluginID] < b.limitFor(pluginID) {
		b.active[pluginID]++
		close(b.lines[pluginID][0])
		b.lines[pluginID] = b.lines[pluginID][1:]
	}
	if len(b.lines[pluginID]) == 0 {
		delete(b.lines, pluginID)
	}
}

// Active returns the current in-flight request count for a plugin. Used by
// the gateway dashboard.
func (b *Bulkhead) Active(pluginID string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.active[pluginID]
}

// Max returns the default per-plugin concurrency limit.
func (b *Bulkhead) Max() int {
	return b.maxConc
}

// Configure sets one plugin's concurrency limit. A limit of zero or less
// leaves it on the default. Slots already held are kept; a lower limit only
// refuses new ones.
func (b *Bulkhead) Configure(pluginID string, limit int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if limit > 0 {
		b.limits[pluginID] = limit
	} else {
		delete(b.limits, pluginID)
	}
	b.callNext(pluginID)
}

// Forget drops a plugin's own limit, when its routes are removed.
func (b *Bulkhead) Forget(pluginID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.limits, pluginID)
	b.callNext(pluginID)
}

// MaxFor returns the concurrency limit in force for a plugin.
func (b *Bulkhead) MaxFor(pluginID string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.limitFor(pluginID)
}

// limitFor is MaxFor with b.mu held.
func (b *Bulkhead) limitFor(pluginID string) int {
	if l, ok := b.limits[pluginID]; ok {
		return l
	}
	return b.maxConc
}
