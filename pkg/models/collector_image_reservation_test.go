package models

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestCollectorImageReservationRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const ttl = 15 * time.Minute
		state := NewEmptyAgentState()
		image := CollectorImageKey("example/image", "sha256:123", "arm64")
		token := state.TryReserveCollectorImageProcessing(image, ttl)
		if token == "" {
			t.Fatal("initial reservation was not granted")
		}
		time.Sleep(10 * time.Minute)
		if state.RenewCollectorImageReservation(image, "wrong-token", ttl) {
			t.Fatal("non-owner renewed the reservation")
		}
		if !state.RenewCollectorImageReservation(image, token, ttl) {
			t.Fatal("owner could not renew the reservation")
		}
		time.Sleep(6 * time.Minute)
		state.CleanupCollectorReservedImages()
		if state.TryReserveCollectorImageProcessing(image, ttl) != "" {
			t.Fatal("another collector acquired the reservation after the original deadline")
		}
		time.Sleep(9 * time.Minute)
		if state.RenewCollectorImageReservation(image, token, ttl) {
			t.Fatal("an expired reservation was renewed")
		}
		nextToken := state.TryReserveCollectorImageProcessing(image, ttl)
		if nextToken == "" || nextToken == token {
			t.Fatal("the expired reservation was not replaced with a new token")
		}
		if state.RenewCollectorImageReservation(image, token, ttl) {
			t.Fatal("the previous owner renewed the replacement reservation")
		}
	})
}
