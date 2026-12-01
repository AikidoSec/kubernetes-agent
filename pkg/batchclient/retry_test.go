package batchclient

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"aikidoSec.kubernetesAgent/pkg/models"
)

func TestSendReturnsStatusAndRetryAfter(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()

	client := &BatchClient{endpoint: server.URL, agentState: models.NewEmptyAgentState(), httpClient: server.Client()}
	err := client.send([]any{"event"})

	if !isRetryable(err) {
		t.Fatal("429 should be retryable")
	}
	if got := retryDelay(err, 1); got != 7*time.Second {
		t.Fatalf("got delay %v, want the Retry-After of 7s", got)
	}
}

func TestSendWithRetriesStopsAtMaxAttemptsOrNonRetryable(t *testing.T) {
	cases := map[int]int{http.StatusServiceUnavailable: 2, http.StatusBadRequest: 1}
	for status, wantRequests := range cases {
		requests := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests++
			w.WriteHeader(status)
		}))

		client := &BatchClient{
			endpoint: server.URL, agentState: models.NewEmptyAgentState(), httpClient: server.Client(),
			logger: slog.New(slog.DiscardHandler), maxSendAttempts: 2,
		}
		// the first backoff is always 0s, so this doesn't sleep
		client.sendWithRetries([]any{"event"})
		server.Close()

		if requests != wantRequests {
			t.Errorf("status %d: got %d requests, want %d", status, requests, wantRequests)
		}
	}
}

func TestRetryPolicy(t *testing.T) {
	cases := []struct {
		name          string
		err           error
		wantRetryable bool
		wantDelay     time.Duration // -1: the jittered backoff, checked by range
	}{
		{"network error", errors.New("connection reset"), true, -1},
		{"5xx without Retry-After", &statusError{statusCode: 503}, true, -1},
		{"429 with long Retry-After is capped", &statusError{statusCode: 429, retryAfter: time.Hour}, true, maxRetryAfter},
		{"400", &statusError{statusCode: 400}, false, -1},
		{"401", &statusError{statusCode: 401}, false, -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isRetryable(tc.err); got != tc.wantRetryable {
				t.Fatalf("retryable: got %v, want %v", got, tc.wantRetryable)
			}
			delay := retryDelay(tc.err, 5)
			if tc.wantDelay >= 0 && delay != tc.wantDelay {
				t.Fatalf("delay: got %v, want %v", delay, tc.wantDelay)
			}
			if tc.wantDelay < 0 && (delay < 0 || delay > 20*time.Second) {
				t.Fatalf("delay: got %v, want the 0-20s backoff", delay)
			}
		})
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	cases := map[string]time.Duration{
		"":                              0,
		"5":                             5 * time.Second,
		"-5":                            0,
		"Thu, 01 Jan 2026 12:00:30 GMT": 30 * time.Second,
		"Thu, 01 Jan 2026 11:00:00 GMT": 0,
		"soon":                          0,
	}
	for value, want := range cases {
		if got := parseRetryAfter(value, now); got != want {
			t.Errorf("parseRetryAfter(%q): got %v, want %v", value, got, want)
		}
	}
}
