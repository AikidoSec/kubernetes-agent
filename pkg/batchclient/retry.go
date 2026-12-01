package batchclient

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strconv"
	"time"
)

// bounds a Retry-After from a misbehaving server, which would otherwise hold a send slot for long
const maxRetryAfter = time.Minute

type statusError struct {
	status     string
	statusCode int
	retryAfter time.Duration
}

func (e *statusError) Error() string {
	return fmt.Sprintf("received non-200 response: %s", e.status)
}

func (c *BatchClient) sendWithRetries(payload []any) {
	for attempt := 1; ; attempt++ {
		err := c.send(payload)
		if err == nil {
			return
		}
		if attempt == 1 {
			c.logger.Error("error sending request", "attempt", attempt, "error", err)
		}
		// 0 keeps retrying every failure forever, which the clients other than threats still do
		if c.maxSendAttempts > 0 && (!isRetryable(err) || attempt >= c.maxSendAttempts) {
			c.logger.Error("dropping batch", "events", len(payload), "attempts", attempt, "error", err)
			return
		}
		time.Sleep(retryDelay(err, attempt))
	}
}

// Other 4xx (bad payload, auth) fail the same way on every attempt, so retrying only delays the drop.
func isRetryable(err error) bool {
	var statusErr *statusError
	if !errors.As(err, &statusErr) {
		return true
	}
	return statusErr.statusCode == http.StatusTooManyRequests || statusErr.statusCode >= 500
}

func retryDelay(err error, attempt int) time.Duration {
	var statusErr *statusError
	if errors.As(err, &statusErr) && statusErr.retryAfter > 0 {
		return min(statusErr.retryAfter, maxRetryAfter)
	}
	// Exponential backoff with jitter
	return time.Duration(rand.IntN(min(5, attempt))*5) * time.Second
}

// Retry-After is either delay-seconds or an HTTP date; 0 means absent or unparseable.
func parseRetryAfter(value string, now time.Time) time.Duration {
	if value == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(value); err == nil {
		return max(0, time.Duration(seconds)*time.Second)
	}
	if at, err := http.ParseTime(value); err == nil {
		return max(0, at.Sub(now))
	}
	return 0
}
