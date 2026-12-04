// Package throttle caps how often one rule fires for the same behavior of one workload, so a noisy
// rule can't flood ingest and the dashboard while every rule + workload row still gets fresh
// detections.
package throttle

import (
	"fmt"
	"hash/maphash"
	"log/slog"
	"math"
	"sync"
	"time"

	"aikidoSec.kubernetesAgent/pkg/models"
)

const sweepInterval = time.Minute

type Options struct {
	// Burst is how many events a rule + workload may send at once after a quiet period.
	Burst int
	// RefillPerMinute is how many more events are allowed per minute once the burst is spent.
	RefillPerMinute float64
	// MaxKeys bounds memory; events for new keys above it pass through untracked.
	MaxKeys int
}

var DefaultOptions = Options{Burst: 10, RefillPerMinute: 1, MaxKeys: 50_000}

type bucketKey struct {
	rule     string
	behavior uint64
}

type bucket struct {
	tokens    float64
	updatedAt time.Time
}

type Throttler struct {
	logger      *slog.Logger
	opts        Options
	seed        maphash.Seed
	mu          sync.Mutex
	buckets     map[bucketKey]*bucket
	lastSweepAt time.Time
	// counted between sweeps and logged as one summary, instead of a line per event
	dropped   int
	untracked int
}

func New(logger *slog.Logger, opts Options) *Throttler {
	throttler := &Throttler{
		logger: logger, opts: opts, seed: maphash.MakeSeed(), buckets: make(map[bucketKey]*bucket),
	}
	// Without a positive rate a spent bucket would never refill, and the throttle would drop everything
	if !(throttler.opts.RefillPerMinute > 0) {
		throttler.opts.RefillPerMinute = DefaultOptions.RefillPerMinute
	}
	return throttler
}

// ApplyOverrides applies the backend's limits to the existing buckets, falling back to the default
// for each missing or unusable field. Null overrides mean the server could not read them, so the
// current limits stay.
func (t *Throttler) ApplyOverrides(overrides *models.ThrottleHeartbeat) {
	if overrides == nil {
		return
	}

	burst := DefaultOptions.Burst
	if overrides.Burst != nil && *overrides.Burst > 0 {
		burst = *overrides.Burst
	}

	refillPerMinute := DefaultOptions.RefillPerMinute
	if overrides.RefillPerMinute != nil && *overrides.RefillPerMinute > 0 && !math.IsInf(*overrides.RefillPerMinute, 1) {
		refillPerMinute = *overrides.RefillPerMinute
	}

	t.setLimits(burst, refillPerMinute)
}

// A raised refill rate counts from the next event, and a lowered burst caps each bucket on its
// next event.
func (t *Throttler) setLimits(burst int, refillPerMinute float64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if burst == t.opts.Burst && refillPerMinute == t.opts.RefillPerMinute {
		return
	}
	t.logger.Info("throttle limits changed", "burst", burst, "refill_per_minute", refillPerMinute,
		"previous_burst", t.opts.Burst, "previous_refill_per_minute", t.opts.RefillPerMinute)
	t.opts.Burst = burst
	t.opts.RefillPerMinute = refillPerMinute
}

// Allow reports whether an event of rule for the workload described by hostname and output
// fields may be sent.
func (t *Throttler) Allow(now time.Time, rule, hostname string, outputFields map[string]any) bool {
	key := bucketKey{rule: rule, behavior: t.behaviorHash(hostname, outputFields)}

	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepIfDue(now)

	b, ok := t.buckets[key]
	if !ok {
		// fail open: losing signal is worse than the memory, and ingest still rate limits per source
		if len(t.buckets) >= t.opts.MaxKeys {
			t.untracked++
			return true
		}
		b = &bucket{tokens: float64(t.opts.Burst), updatedAt: now}
		t.buckets[key] = b
	}
	b.tokens = t.refilled(b, now)
	b.updatedAt = now

	if b.tokens < 1 {
		t.dropped++
		return false
	}
	b.tokens--
	return true
}

func (t *Throttler) refilled(b *bucket, now time.Time) float64 {
	elapsed := max(0, now.Sub(b.updatedAt))
	return min(float64(t.opts.Burst), b.tokens+elapsed.Minutes()*t.opts.RefillPerMinute)
}

// A full bucket behaves exactly like a missing one, so dropping it bounds memory to active keys.
func (t *Throttler) sweepIfDue(now time.Time) {
	if now.Sub(t.lastSweepAt) < sweepInterval {
		return
	}
	t.lastSweepAt = now
	for key, b := range t.buckets {
		if t.refilled(b, now) >= float64(t.opts.Burst) {
			delete(t.buckets, key)
		}
	}
	if t.dropped > 0 || t.untracked > 0 {
		t.logger.Info("throttled noisy threat detections",
			"dropped", t.dropped, "untracked_over_key_cap", t.untracked, "tracked_keys", len(t.buckets))
	}
	t.dropped = 0
	t.untracked = 0
}

func (t *Throttler) behaviorHash(hostname string, outputFields map[string]any) uint64 {
	var hash maphash.Hash
	hash.SetSeed(t.seed)
	parts := []string{
		workloadKey(hostname, outputFields),
		fmt.Sprint(outputFields["user.uid"]),
		stringField(outputFields, "proc.exepath"),
		stringField(outputFields, "fd.name"),
	}
	for _, part := range parts {
		hash.WriteString(part)
		hash.WriteByte(0) // Separates the parts, so "ab"+"c" and "a"+"bc" hash differently
	}
	return hash.Sum64()
}

// Same grain as endpoint-server-ingest's workload_id.
func workloadKey(hostname string, outputFields map[string]any) string {
	if podName := stringField(outputFields, "k8s.pod.name"); podName != "" {
		return "pod/" + stringField(outputFields, "k8s.ns.name") + "/" + podName
	}
	if containerID := stringField(outputFields, "container.id"); containerID != "" && containerID != "host" {
		return "container/" + containerID
	}
	return "host/" + hostname
}

func stringField(fields map[string]any, name string) string {
	value, _ := fields[name].(string)
	return value
}
