package models

import (
	"encoding/json"
	"io"

	"k8s.io/apimachinery/pkg/runtime/schema"
)

type ThreatDetectionHeartbeat struct {
	Enabled           bool                        `json:"enabled"`
	Rules             *[]string                   `json:"rules"`
	Exceptions        *[]ThreatDetectionException `json:"exceptions"`
	DefaultExceptions *VersionedThreatExceptions  `json:"default_exceptions,omitempty"`
	Throttle          *ThrottleHeartbeat          `json:"throttle"`
}

type ThrottleHeartbeat struct {
	Burst           *int     `json:"burst"`
	RefillPerMinute *float64 `json:"refill_per_minute"`
}

type VersionedThreatExceptions struct {
	Version    int64                      `json:"version"`
	Exceptions []ThreatDetectionException `json:"exceptions"`
}

type HeartbeatResponse struct {
	Cluster                    Cluster                   `json:"cluster"`
	Token                      string                    `json:"token"`
	MonitoredResources         []schema.GroupVersionKind `json:"monitoredResources"`
	ImageCacheHash             *int64                    `json:"imageCacheHash,omitempty"`
	ImageCacheHashV2           *int64                    `json:"imageCacheHashV2,omitempty"`
	ThreatDetection            ThreatDetectionHeartbeat  `json:"threat_detection"`
	DesiredAgentDigest         string                    `json:"desired_agent_digest"`
	DesiredSBOMCollectorDigest string                    `json:"desired_sbom_collector_digest"`
	DesiredFalcoDigest         string                    `json:"desired_falco_digest"`
}

func (h *HeartbeatResponse) FromJSON(r io.Reader) error {
	return json.NewDecoder(r).Decode(h)
}

func (h *HeartbeatResponse) ToJSON(w io.Writer) error {
	return json.NewEncoder(w).Encode(h)
}
