package batchclient

import (
	"math/rand/v2"
	"time"
)

func (c *BatchClient) sendWithRetries(payload []any) {
	for attempt := 1; ; attempt++ {
		err := c.send(payload)
		if err == nil {
			return
		}
		if attempt == 1 {
			c.logger.Error("error sending request", "attempt", attempt, "error", err)
		}
		// 0 keeps retrying forever, which the clients other than threats still do
		if c.maxSendAttempts > 0 && attempt >= c.maxSendAttempts {
			c.logger.Error("dropping batch", "events", len(payload), "attempts", attempt, "error", err)
			return
		}

		// Exponential backoff with jitter
		d := rand.IntN(min(5, attempt)) * 5
		time.Sleep(time.Duration(d) * time.Second)
	}
}
