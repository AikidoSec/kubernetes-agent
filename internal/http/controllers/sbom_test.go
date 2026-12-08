package controllers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"aikidoSec.kubernetesAgent/internal/services/sbom"
	"aikidoSec.kubernetesAgent/pkg/imagescache"
	"aikidoSec.kubernetesAgent/pkg/models"
)

func TestRenewImageReservation(t *testing.T) {
	mux := http.NewServeMux()
	NewSBOMController(nil, sbom.NewService(nil, models.NewEmptyAgentState(), imagescache.NewImagesCache())).RegisterRoutes(mux)
	getStatus := func() models.CollectorImageStatus {
		t.Helper()
		res := httptest.NewRecorder()
		mux.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/sbom-collector/image-status?image=example/image&digest=sha256:123&architecture=arm64", nil))
		var status models.CollectorImageStatus
		if err := json.Unmarshal(res.Body.Bytes(), &status); res.Code != http.StatusOK || err != nil {
			t.Fatalf("getting image status failed: %d %s", res.Code, res.Body.String())
		}
		return status
	}
	owner := getStatus()
	if owner.IsReserved || owner.ReservationToken == "" {
		t.Fatal("first collector did not receive an ownership token")
	}
	if contender := getStatus(); !contender.IsReserved || contender.ReservationToken != "" {
		t.Fatal("second collector did not see a reservation or received its token")
	}
	for _, tc := range []struct {
		architecture, token string
		want                int
	}{
		{"arm64", "", http.StatusBadRequest},
		{"arm64", "wrong-token", http.StatusConflict},
		{"amd64", owner.ReservationToken, http.StatusConflict},
		{"arm64", owner.ReservationToken, http.StatusNoContent},
	} {
		status := owner
		status.Architecture, status.ReservationToken = tc.architecture, tc.token
		body, err := json.Marshal(status)
		if err != nil {
			t.Fatal(err)
		}
		res := httptest.NewRecorder()
		mux.ServeHTTP(res, httptest.NewRequest(http.MethodPost, "/sbom-collector/image-reservation/renew", bytes.NewReader(body)))
		if res.Code != tc.want {
			t.Errorf("got status %d, want %d: %s", res.Code, tc.want, res.Body.String())
		}
	}
}
