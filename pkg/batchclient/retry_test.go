package batchclient

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"aikidoSec.kubernetesAgent/pkg/models"
)

func TestSendWithRetriesDropsBatchAtMaxAttempts(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	client := &BatchClient{
		endpoint: server.URL, agentState: models.NewEmptyAgentState(), httpClient: server.Client(),
		logger: slog.New(slog.DiscardHandler), maxSendAttempts: 2,
	}
	// the first backoff is always 0s, so this doesn't sleep
	client.sendWithRetries([]any{"event"})

	if requests != 2 {
		t.Fatalf("got %d requests, want 2", requests)
	}
}
