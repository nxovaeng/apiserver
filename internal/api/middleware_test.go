package api

import (
	"fmt"
	"testing"
	"time"
)

// TestSlidingWindowLimiterPrunesIdleKeys verifies the full sweep: once the
// key space grows past maxLimiterKeys, a record prunes expired entries
// for every key instead of only the accessed one.
func TestSlidingWindowLimiterPrunesIdleKeys(t *testing.T) {
	l := NewSlidingWindowLimiter(1000, 200*time.Millisecond)
	for i := 0; i < maxLimiterKeys+100; i++ {
		if !l.RecordAndAllow(fmt.Sprintf("10.0.0.%d", i)) {
			t.Fatalf("unexpected limit at key %d", i)
		}
	}
	if len(l.attempts) != maxLimiterKeys+100 {
		t.Fatalf("keys = %d, want %d", len(l.attempts), maxLimiterKeys+100)
	}

	time.Sleep(250 * time.Millisecond)
	l.RecordAndAllow("10.9.9.9")
	if len(l.attempts) != 1 {
		t.Fatalf("keys after sweep = %d, want 1 (only the fresh key)", len(l.attempts))
	}
}
