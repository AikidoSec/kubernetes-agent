package throttle

import (
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	"aikidoSec.kubernetesAgent/pkg/models"
)

var start = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func newThrottler(opts Options) *Throttler {
	return New(slog.New(slog.DiscardHandler), opts)
}

func pod(name string) map[string]any {
	return map[string]any{"k8s.ns.name": "default", "k8s.pod.name": name}
}

func TestAllowSpendsBurstThenRefills(t *testing.T) {
	throttler := newThrottler(Options{Burst: 2, RefillPerMinute: 1, MaxKeys: 10})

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
	throttler := newThrottler(Options{Burst: 1, RefillPerMinute: 1, MaxKeys: 10})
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

func TestAllowGivesEachBehaviorItsOwnBucket(t *testing.T) {
	throttler := newThrottler(Options{Burst: 1, RefillPerMinute: 1, MaxKeys: 10})
	behavior := func(exepath string, uid float64, fdName string) map[string]any {
		return map[string]any{"k8s.ns.name": "default", "k8s.pod.name": "a",
			"proc.exepath": exepath, "user.uid": uid, "fd.name": fdName}
	}
	throttler.Allow(start, "rule", "node", behavior("/bin/cat", 1000, "/etc/shadow"))

	if !throttler.Allow(start, "rule", "node", behavior("/usr/bin/curl", 1000, "/etc/shadow")) {
		t.Fatal("another program was throttled")
	}
	if !throttler.Allow(start, "rule", "node", behavior("/bin/cat", 0, "/etc/shadow")) {
		t.Fatal("another user was throttled")
	}
	if !throttler.Allow(start, "rule", "node", behavior("/bin/cat", 1000, "/etc/passwd")) {
		t.Fatal("another file was throttled")
	}
	if throttler.Allow(start, "rule", "node", behavior("/bin/cat", 1000, "/etc/shadow")) {
		t.Fatal("the same behavior was not throttled")
	}
}

func TestAllowTellsLongNamesApartByTheirEnd(t *testing.T) {
	throttler := newThrottler(Options{Burst: 1, RefillPerMinute: 1, MaxKeys: 10})
	prefix := strings.Repeat("x", 4096)

	throttler.Allow(start, "rule", "node", pod(prefix+"a"))

	if !throttler.Allow(start, "rule", "node", pod(prefix+"b")) {
		t.Fatal("a workload was throttled because of another with the same long prefix")
	}
	if throttler.Allow(start, "rule", "node", pod(prefix+"a")) {
		t.Fatal("the same long name was not throttled")
	}
}

func TestApplyOverridesCapsExistingBucketsAtLoweredBurst(t *testing.T) {
	throttler := newThrottler(Options{Burst: 5, RefillPerMinute: 1, MaxKeys: 10})
	throttler.Allow(start, "rule", "node", pod("a"))

	burst := 2
	throttler.ApplyOverrides(&models.ThrottleHeartbeat{Burst: &burst})

	for i, want := range []bool{true, true, false} {
		if got := throttler.Allow(start, "rule", "node", pod("a")); got != want {
			t.Fatalf("event %d: got %v, want %v", i, got, want)
		}
	}
}

func TestAllowFailsOpenAboveKeyCap(t *testing.T) {
	throttler := newThrottler(Options{Burst: 1, RefillPerMinute: 1, MaxKeys: 1})
	throttler.Allow(start, "rule", "node", pod("a"))

	for range 3 {
		if !throttler.Allow(start, "rule", "node", pod("b")) {
			t.Fatal("untracked key was throttled")
		}
	}
}

func TestSweepDropsRefilledBuckets(t *testing.T) {
	throttler := newThrottler(Options{Burst: 1, RefillPerMinute: 60, MaxKeys: 10})
	throttler.Allow(start, "rule", "node", pod("a"))

	throttler.Allow(start.Add(time.Minute), "rule", "node", pod("b"))

	if len(throttler.buckets) != 1 {
		t.Fatalf("got %d buckets, want only the new one", len(throttler.buckets))
	}
}

func TestApplyOverrides(t *testing.T) {
	burst := func(v int) *int { return &v }
	rate := func(v float64) *float64 { return &v }

	tests := []struct {
		name          string
		overrides     *models.ThrottleHeartbeat
		wantBurst     int
		wantPerMinute float64
	}{
		{"null overrides keep the current limits", nil, 5, 3},
		{"no overrides use the defaults", &models.ThrottleHeartbeat{}, 10, 1},
		{"a fractional rate refills slower than once a minute", &models.ThrottleHeartbeat{Burst: burst(20), RefillPerMinute: rate(0.2)}, 20, 0.2},
		{"each field falls back on its own", &models.ThrottleHeartbeat{Burst: burst(0), RefillPerMinute: rate(6)}, 10, 6},
		{"a non-positive rate uses the default", &models.ThrottleHeartbeat{RefillPerMinute: rate(-1)}, 10, 1},
		{"an infinite rate uses the default", &models.ThrottleHeartbeat{RefillPerMinute: rate(math.Inf(1))}, 10, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			throttler := newThrottler(Options{Burst: 5, RefillPerMinute: 3, MaxKeys: 10})

			throttler.ApplyOverrides(tt.overrides)

			if throttler.opts.Burst != tt.wantBurst || throttler.opts.RefillPerMinute != tt.wantPerMinute {
				t.Fatalf("got (%d, %v), want (%d, %v)",
					throttler.opts.Burst, throttler.opts.RefillPerMinute, tt.wantBurst, tt.wantPerMinute)
			}
		})
	}
}
