package resolver

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestRaceCandidatesClosesSuccessesWhenCancelled(t *testing.T) {
	// Cancel the race at the moment an attempt succeeds. Every successful
	// result that the caller does not receive must be closed.
	candidates := []net.IPAddr{{IP: net.ParseIP("192.0.2.1")}}
	var opened, closed atomic.Int64
	for range 2000 {
		ctx, cancel := context.WithCancel(context.Background())
		var once sync.Once
		attempt := func(context.Context, net.IPAddr) (int, error) {
			opened.Add(1)
			once.Do(cancel)
			return 1, nil
		}
		value, err := RaceCandidates(ctx, candidates, attempt, func(int) { closed.Add(1) })
		if err == nil && value == 1 {
			// The caller owns a returned result.
			closed.Add(1)
		}
		cancel()
	}
	// Closing can finish after RaceCandidates returns, in the attempt's own
	// goroutine. Wait for that, also on a slow machine.
	deadline := time.Now().Add(5 * time.Second)
	for closed.Load() != opened.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if o, c := opened.Load(), closed.Load(); o != c {
		t.Fatalf("opened %d results, closed %d", o, c)
	}
}

func TestRaceCandidatesKeepsStaggerAfterFastFailure(t *testing.T) {
	// The first address fails at once and the second never answers. The third
	// must still start after the normal delay.
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		candidates := []net.IPAddr{
			{IP: net.ParseIP("2001:db8::1")},
			{IP: net.ParseIP("192.0.2.1")},
			{IP: net.ParseIP("192.0.2.2")},
		}
		started := time.Now()
		got, err := RaceCandidates(ctx, candidates, func(ctx context.Context, addr net.IPAddr) (string, error) {
			switch {
			case addr.IP.Equal(candidates[0].IP):
				return "", errors.New("network is unreachable")
			case addr.IP.Equal(candidates[1].IP):
				<-ctx.Done()
				return "", ctx.Err()
			}
			return addr.String(), nil
		}, nil)
		if err != nil || got != "192.0.2.2" {
			t.Fatalf("winner = %q, error = %v; want 192.0.2.2", got, err)
		}
		if elapsed := time.Since(started); elapsed != happyEyeballsDelay {
			t.Fatalf("race took %s, want %s", elapsed, happyEyeballsDelay)
		}
	})
}
