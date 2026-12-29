package controllers

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"

	"aikidoSec.kubernetesAgent/internal/services/sbom"
	"aikidoSec.kubernetesAgent/pkg/models"
)

const sessionTokenHeader = "X-Aikido-Session-Token"

type SBOMController struct {
	service *sbom.Service
	logger  *slog.Logger
}

func NewSBOMController(logger *slog.Logger, svc *sbom.Service) *SBOMController {
	return &SBOMController{
		service: svc,
		logger:  logger,
	}
}

func (c *SBOMController) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("PUT /sbom-collector/session-token", c.CreateSessionToken)
	mux.HandleFunc("GET /sbom-collector/config", c.requireSessionToken(c.GetCollectorConfig))
	mux.HandleFunc("GET /sbom-collector/token", c.requireSessionToken(c.GetCollectorToken))
	mux.HandleFunc("GET /sbom-collector/image-status", c.GetImageProcessingStatus)
	mux.HandleFunc("POST /sbom-collector/image-status", c.SetImageProcessingStatus)
}

// Mirrors AWS IMDSv2: needing a PUT and then a custom header keeps SSRF from reading the cluster token.
func (c *SBOMController) requireSessionToken(next http.HandlerFunc) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		if !c.service.IsValidSessionToken(r.Header.Get(sessionTokenHeader)) {
			http.Error(rw, "missing or invalid session token", http.StatusUnauthorized)
			return
		}

		next(rw, r)
	}
}

func (c *SBOMController) CreateSessionToken(rw http.ResponseWriter, _ *http.Request) {
	rw.Header().Set("Content-Type", "application/json")

	if err := json.NewEncoder(rw).Encode(models.CollectorToken{Token: c.service.CreateSessionToken()}); err != nil {
		http.Error(rw, fmt.Sprintf("error encoding response: %s", err.Error()), http.StatusInternalServerError)
		return
	}
}

func (c *SBOMController) GetCollectorConfig(rw http.ResponseWriter, r *http.Request) {
	cfg, err := c.service.HandleGetCollectorConfig(r.Context())
	if err != nil {
		http.Error(rw, fmt.Sprintf("error generating SBOM collector config: %s", err.Error()), http.StatusInternalServerError)
		return
	}

	rw.Header().Set("Content-Type", "application/json")

	if err := json.NewEncoder(rw).Encode(cfg); err != nil {
		http.Error(rw, fmt.Sprintf("error encoding response: %s", err.Error()), http.StatusInternalServerError)
		return
	}
}

func (c *SBOMController) GetCollectorToken(rw http.ResponseWriter, _ *http.Request) {
	t := c.service.GetAPIToken()
	rw.Header().Set("Content-Type", "application/json")

	if err := json.NewEncoder(rw).Encode(models.CollectorToken{Token: t}); err != nil {
		http.Error(rw, fmt.Sprintf("error encoding response: %s", err.Error()), http.StatusInternalServerError)
		return
	}
}

func (c *SBOMController) GetImageProcessingStatus(rw http.ResponseWriter, r *http.Request) {
	image := r.URL.Query().Get("image")
	if image == "" {
		http.Error(rw, "missing `image` from query parameters", http.StatusBadRequest)
		return
	}

	digest := r.URL.Query().Get("digest")
	if digest == "" {
		http.Error(rw, "missing `digest` from query parameters", http.StatusBadRequest)
		return
	}

	// The architecture is optional, older collectors don't send it.
	architecture := r.URL.Query().Get("architecture")

	imageStatus, err := c.service.HandleGetImageProcessingStatus(r.Context(), image, digest, architecture)
	if err != nil {
		http.Error(rw, fmt.Sprintf("error getting image processing status: %s", err.Error()), http.StatusInternalServerError)
		return
	}

	rw.Header().Set("Content-Type", "application/json")

	if err := json.NewEncoder(rw).Encode(imageStatus); err != nil {
		http.Error(rw, fmt.Sprintf("error encoding response: %s", err.Error()), http.StatusInternalServerError)
		return
	}
}

func (c *SBOMController) SetImageProcessingStatus(rw http.ResponseWriter, r *http.Request) {
	var imageStatus models.CollectorImageStatus
	if err := json.NewDecoder(r.Body).Decode(&imageStatus); err != nil {
		http.Error(rw, "invalid request body", http.StatusBadRequest)
		return
	}

	if imageStatus.Image == "" {
		http.Error(rw, "image field must be non-empty", http.StatusBadRequest)
		return
	}

	err := c.service.HandleSetImageProcessingStatus(r.Context(), imageStatus)
	if err != nil {
		http.Error(rw, fmt.Sprintf("error setting image processing status: %s", err.Error()), http.StatusInternalServerError)
		return
	}

	rw.WriteHeader(http.StatusOK)
}
