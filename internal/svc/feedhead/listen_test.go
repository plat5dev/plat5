package feedhead

import (
	"testing"
	"time"
)

func TestListenBackoffResetsOnlyAfterSustainedUptime(t *testing.T) {
	// Immediate disconnect (e.g. transaction-mode pooler dropping LISTEN) must NOT reset backoff.
	backoff := pgListenMinBackoff
	for _, wantSleep := range []time.Duration{
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		30 * time.Second,
		30 * time.Second,
	} {
		backoff = backoffAfterDisconnect(backoff, 50*time.Millisecond)
		if backoff != wantSleep {
			t.Fatalf("short-lived disconnect backoff = %v, want %v", backoff, wantSleep)
		}
		backoff = nextListenBackoff(backoff)
	}

	// Just below threshold still preserves escalated backoff.
	if got := backoffAfterDisconnect(16*time.Second, pgListenStableDuration-time.Millisecond); got != 16*time.Second {
		t.Fatalf("below threshold backoff = %v, want 16s", got)
	}

	// Sustained healthy connection (>= pgListenStableDuration) resets backoff to pgListenMinBackoff.
	if got := backoffAfterDisconnect(30*time.Second, pgListenStableDuration); got != pgListenMinBackoff {
		t.Fatalf("at threshold backoff = %v, want %v", got, pgListenMinBackoff)
	}
	if got := backoffAfterDisconnect(30*time.Second, time.Minute); got != pgListenMinBackoff {
		t.Fatalf("above threshold backoff = %v, want %v", got, pgListenMinBackoff)
	}
}
