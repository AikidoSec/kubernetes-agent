package models

import (
	"encoding/json"
	"io"
)

type HeartbeatPayload struct {
	AgentVersion       string         `json:"agent_version"`
	AgentImage         string         `json:"agent_image"`
	CollectorVersion   string         `json:"collector_version"`
	CollectorImage     string         `json:"collector_image"`
	FalcoVersion       string         `json:"falco_version"`
	FalcoImage         string         `json:"falco_image"`
	IsInitialHeartbeat bool           `json:"is_initial_heartbeat"`
	ClusterIdentifier  string         `json:"cluster_identifier"`
	Metrics            string         `json:"metrics"`
	NamespaceEvents    string         `json:"namespace_events"`
	HelmChartsVersion  string         `json:"helm_charts_version"`
	AgentPodName       string         `json:"agent_pod_name"`
	AgentNamespace     string         `json:"agent_namespace"`
	ThreatRulesCount   map[string]int `json:"threat_rules_count"`
}

func (p *HeartbeatPayload) FromJSON(r io.Reader) error {
	return json.NewDecoder(r).Decode(p)
}

func (p *HeartbeatPayload) ToJSON(w io.Writer) error {
	return json.NewEncoder(w).Encode(p)
}
