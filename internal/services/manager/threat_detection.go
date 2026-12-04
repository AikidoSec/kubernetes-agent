package manager

import (
	"context"
	"slices"

	"aikidoSec.kubernetesAgent/internal/falco"
	"aikidoSec.kubernetesAgent/pkg/models"
)

// Keys in the kubernetes-agent-falco-rules ConfigMap (mounted at /etc/falco/rules.d/).
const (
	threatDetectionRulesKey      = "01-threat-detection-rules.yaml"
	threatDetectionExceptionsKey = "02-threat-detection-exceptions.yaml"
)

type threatDetectionConfig struct {
	rules      []string
	exceptions []models.ThreatDetectionException
}

func (s *Service) handleThreatDetectionHeartbeat(ctx context.Context, td models.ThreatDetectionHeartbeat) {
	wasEnabled := s.IsThreatDetectionEnabled()
	enabledChanged := wasEnabled != td.Enabled

	if enabledChanged {
		s.logger.LogInfo("threat detection enabled changed from heartbeat response", "enabled", td.Enabled)
		// The proxy must stop forwarding events immediately on disable, even if
		// the Kubernetes configuration cannot be cleared yet.
		s.SetThreatDetectionEnabled(td.Enabled)
	}

	if !s.IsRuntimeDetectionAvailable() {
		return
	}

	if enabledChanged && td.Enabled {
		falcoVersion, err := loadDaemonSetVersion(ctx, s.kubernetesClientSet, s.GetAgentNamespace(), s.GetFalcoDaemonSetName())
		if err != nil {
			s.logger.ReportError(ctx, err, "error loading falco version from daemonset", "managerError")
		} else {
			s.SetFalcoVersion(falcoVersion)
		}
	} else if enabledChanged {
		s.SetFalcoVersion("")
	}

	current := threatDetectionConfig{
		rules:      s.GetEnabledThreatRules(),
		exceptions: s.GetThreatDetectionExceptions(),
	}
	desired := current
	if s.pendingThreatDetectionConfig != nil {
		desired = *s.pendingThreatDetectionConfig
	}
	if td.Enabled {
		// A null field means the server could not load it. Keep the last known
		// desired value, including one that still needs to be applied.
		if td.Rules != nil {
			desired.rules = *td.Rules
		}
		if td.Exceptions != nil {
			desired.exceptions = *td.Exceptions
		}
	} else {
		desired = threatDetectionConfig{}
	}

	// After a failed request the ConfigMaps may be partially updated. Rewrite
	// both even if the latest heartbeat reverts to the last committed config.
	fullSync := enabledChanged || s.pendingThreatDetectionConfig != nil
	if !fullSync && !td.Enabled {
		return // Threat detection is already disabled and no cleanup is pending.
	}

	rulesChanged := !slices.Equal(current.rules, desired.rules)
	exceptionsChanged := !slices.EqualFunc(current.exceptions, desired.exceptions, models.ThreatDetectionExceptionEqual)
	if !fullSync && !rulesChanged && !exceptionsChanged {
		return
	}

	s.pendingThreatDetectionConfig = &desired
	if fullSync || rulesChanged {
		if err := s.writeFalcoRulesOverride(ctx, desired.rules); err != nil {
			s.logger.ReportError(ctx, err, "error updating enabled threat detection rules", "managerError")
			return
		}
	}
	if fullSync || exceptionsChanged {
		var embeddedRules *string
		if fullSync {
			rules := ""
			if td.Enabled {
				rules = string(falco.EmbeddedThreatRules)
			}
			embeddedRules = &rules
		}
		if err := s.writeFalcoRulesFiles(ctx, desired.exceptions, embeddedRules); err != nil {
			s.logger.ReportError(ctx, err, "error updating threat detection rules files", "managerError")
			return
		}
	}
	if err := s.restartDaemonSet(ctx, s.GetFalcoDaemonSetName()); err != nil {
		s.logger.ReportError(ctx, err, "error restarting threat detection daemonset", "managerError")
		return
	}

	// The rollout was requested successfully; this does not wait for pod readiness.
	s.SetEnabledThreatRules(desired.rules)
	s.SetThreatDetectionExceptions(desired.exceptions)
	s.pendingThreatDetectionConfig = nil
}
