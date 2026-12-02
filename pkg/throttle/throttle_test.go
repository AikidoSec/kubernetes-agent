package throttle

import (
	"log/slog"
	"strings"
	"testing"
	"time"
)

var start = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func newThrottler(opts Options) *Throttler {
	return New(slog.New(slog.DiscardHandler), opts)
}

func pod(name string) map[string]any {
	return map[string]any{"k8s.ns.name": "default", "k8s.pod.name": name}
}

func TestAllowSpendsBurstThenRefills(t *testing.T) {
	throttler := newThrottler(Options{Burst: 2, RefillEvery: time.Minute, MaxKeys: 10})

	for i, want := range []bool{true, true, false} {
		if got := throttler.Allow(start, "rule", "node", pod("a")); got != want {
			t.Fatalf("event %d: got %v, want %v", i, got, want)
		}
	}
	if throttler.Allow(start.Add(59*time.Second), "rule", "node", pod("a")) {
		t.Fatal("allowed before a token refilled")
	}
	if !throttler.Allow(start.Add(time.Minute), "rule", "node", pod("a")) {
		t.Fatal("not allowed after a token refilled")
	}
}

func TestAllowKeepsRuleAndWorkloadIndependent(t *testing.T) {
	throttler := newThrottler(Options{Burst: 1, RefillEvery: time.Minute, MaxKeys: 10})
	throttler.Allow(start, "rule", "node", pod("a"))

	if !throttler.Allow(start, "rule", "node", pod("b")) {
		t.Fatal("another workload was throttled")
	}
	if !throttler.Allow(start, "other-rule", "node", pod("a")) {
		t.Fatal("another rule was throttled")
	}
	if !throttler.Allow(start, "rule", "other-node", nil) {
		t.Fatal("another host was throttled")
	}
}

func TestAllowTellsLongNamesApartByTheirEnd(t *testing.T) {
	throttler := newThrottler(Options{Burst: 1, RefillEvery: time.Minute, MaxKeys: 10})
	prefix := strings.Repeat("x", 4096)

	throttler.Allow(start, "rule", "node", pod(prefix+"a"))

	if !throttler.Allow(start, "rule", "node", pod(prefix+"b")) {
		t.Fatal("a workload was throttled because of another with the same long prefix")
	}
	if throttler.Allow(start, "rule", "node", pod(prefix+"a")) {
		t.Fatal("the same long name was not throttled")
	}
}

func TestAllowFailsOpenAboveKeyCap(t *testing.T) {
	throttler := newThrottler(Options{Burst: 1, RefillEvery: time.Minute, MaxKeys: 1})
	throttler.Allow(start, "rule", "node", pod("a"))

	for range 3 {
		if !throttler.Allow(start, "rule", "node", pod("b")) {
			t.Fatal("untracked key was throttled")
		}
	}
}

func TestSweepDropsRefilledBuckets(t *testing.T) {
	throttler := newThrottler(Options{Burst: 1, RefillEvery: time.Second, MaxKeys: 10})
	throttler.Allow(start, "rule", "node", pod("a"))

	throttler.Allow(start.Add(time.Minute), "rule", "node", pod("b"))

	if len(throttler.buckets) != 1 {
		t.Fatalf("got %d buckets, want only the new one", len(throttler.buckets))
	}
}
