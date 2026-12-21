package route

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/sageparadax/Tunnel-Panel/internal/rules"
)

// staleSnapshotBackend hands out one lower reading first and a higher one
// second, holding the first until the test lets it go. That reproduces a sample
// that reads before a rebuild and is applied after another sample has already
// seen the rebuilt counter.
type staleSnapshotBackend struct {
	*rules.Fake
	read    chan struct{}
	release chan struct{}

	mu    sync.Mutex
	calls int
}

func (b *staleSnapshotBackend) Counters(ctx context.Context) (map[int64]rules.Counter, error) {
	b.mu.Lock()
	b.calls++
	call := b.calls
	b.mu.Unlock()

	if call == 1 {
		close(b.read)
		<-b.release
		return counter(1, 4_000, 4_000), nil
	}
	return counter(1, 8_000, 8_000), nil
}

// TestParallelSamplesWithAStaleSnapshotDoNotDoubleCount covers A2A-001: reading
// the counters outside the lock lets an older snapshot be applied after a newer
// one, so its lower value looks like a reset and its bytes are added a second
// time. Serialising the read with the fold keeps the snapshots in order.
func TestParallelSamplesWithAStaleSnapshotDoNotDoubleCount(t *testing.T) {
	ctx, accounting, _, _ := newAccounting(t)

	backend := &staleSnapshotBackend{
		Fake:    rules.NewFake(),
		read:    make(chan struct{}),
		release: make(chan struct{}),
	}
	accounting.backend = backend

	// First sighting: 1000 bytes start the total rather than being added.
	accounting.Observe(counter(1, 1_000, 1_000), time.Now())

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		accounting.Sample(ctx)
	}()
	<-backend.read

	go func() {
		defer wg.Done()
		accounting.Sample(ctx)
	}()

	// With the lock held around the read, the second sample cannot overtake the
	// first; without it, the second applies the 8000 before the first's 4000.
	time.Sleep(100 * time.Millisecond)
	close(backend.release)
	wg.Wait()

	traffic, ok := accounting.Traffic(1)
	if !ok {
		t.Fatal("the rule has no traffic figures")
	}
	// 1000 seen first, then 4000 (+3000), then 8000 (+4000): 7000 in total.
	if traffic.RxBytesSinceCreation != 7_000 || traffic.TxBytesSinceCreation != 7_000 {
		t.Fatalf("the totals are rx=%d tx=%d, want 7000/7000: a stale snapshot was counted",
			traffic.RxBytesSinceCreation, traffic.TxBytesSinceCreation)
	}
	if traffic.ResetDetected {
		t.Error("an in-order sample was reported as a reset")
	}
}
