package manager

import (
	"context"
	"fmt"
	"slices"

	"aikidoSec.kubernetesAgent/internal/falco"
	"aikidoSec.kubernetesAgent/pkg/models"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Keys in the kubernetes-agent-falco-rules ConfigMap (mounted at /etc/falco/rules.d/).
const (
	threatDetectionRulesKey      = "01-threat-detection-rules.yaml"
	threatDetectionExceptionsKey = "02-threat-detection-exceptions.yaml"
)

func (s *Service) handleThreatDetectionHeartbeat(ctx context.Context, td models.ThreatDetectionHeartbeat) {
	s.syncThreatDetectionConfig(ctx, td, false)
}

func (s *Service) syncThreatDetectionConfig(ctx context.Context, td models.ThreatDetectionHeartbeat, initializing bool) {
	wasEnabled := s.IsThreatDetectionEnabled()
	enabledChanged := wasEnabled != td.Enabled

	if initializing {
		// Seed state even if the runtime detection deployment is unavailable.
		s.SetThreatDetectionEnabled(td.Enabled)
		if td.Rules != nil {
			s.SetEnabledThreatRules(*td.Rules)
		}
		if td.Exceptions != nil {
			s.SetThreatDetectionExceptions(*td.Exceptions)
		}
	} else if enabledChanged {
		s.logger.LogInfo("threat detection enabled changed from heartbeat response", "enabled", td.Enabled)
		s.SetThreatDetectionEnabled(td.Enabled)
	}

	if !s.IsRuntimeDetectionAvailable() {
		return
	}

	if td.Enabled && (initializing || enabledChanged) {
		falcoVersion, err := loadDaemonSetVersion(ctx, s.kubernetesClientSet, s.GetAgentNamespace(), s.GetFalcoDaemonSetName())
		if err != nil {
			s.logger.ReportError(ctx, err, "error loading falco version from daemonset", "managerError")
		}
		if err == nil || !initializing {
			s.SetFalcoVersion(falcoVersion)
		}
		if err := s.WriteEmbeddedThreatRules(ctx); err != nil {
			s.logger.ReportError(ctx, err, "error writing embedded threat rules to configmap", "managerError")
		}
	}

	clearing := !initializing && enabledChanged && !td.Enabled
	if clearing {
		// Disabling: clear in-memory state and rebuild all three ConfigMap files so they end up
		// in a known-empty state.
		s.SetFalcoVersion("")
		s.SetEnabledThreatRules([]string{})
		if err := s.ClearEmbeddedThreatRules(ctx); err != nil {
			s.logger.ReportError(ctx, err, "error clearing embedded threat rules from configmap", "managerError")
		}
	}

	if !td.Enabled && !clearing {
		return
	}

	// null means the server could not load rules/exceptions — keep current state unchanged.
	rulesChanged := !initializing && td.Enabled && rulesChangedFromHeartbeat(s.GetEnabledThreatRules(), td.Rules)
	exceptionsChanged := !initializing && td.Enabled && exceptionsChangedFromHeartbeat(s.GetThreatDetectionExceptions(), td.Exceptions)
	fullSync := initializing || clearing

	if rulesChanged {
		s.logger.LogInfo("threat detection rules changed from heartbeat response", "current rules", s.GetEnabledThreatRules(), "new rules", *td.Rules)
		s.SetEnabledThreatRules(*td.Rules)
	}
	if fullSync || rulesChanged {
		if err := s.rebuildFalcoRulesConfig(ctx); err != nil {
			message := "error updating enabled threat detection rules"
			if clearing {
				message = "error clearing threat detection rules override from configmap"
			}
			s.logger.ReportError(ctx, err, message, "managerError")
		}
	}

	if clearing {
		s.SetThreatDetectionExceptions([]models.ThreatDetectionException{})
	} else if exceptionsChanged {
		s.logger.LogInfo("threat detection exceptions changed from heartbeat response")
		s.SetThreatDetectionExceptions(*td.Exceptions)
	}
	if fullSync || exceptionsChanged {
		if err := s.rebuildFalcoExceptionsConfig(ctx); err != nil {
			message := "error updating threat detection exceptions"
			if clearing {
				message = "error clearing threat detection exceptions from configmap"
			}
			s.logger.ReportError(ctx, err, message, "managerError")
		}
	}

	if fullSync || rulesChanged || exceptionsChanged {
		if err := s.restartDaemonSet(ctx, s.GetFalcoDaemonSetName()); err != nil {
			s.logger.ReportError(ctx, err, "error restarting threat detection daemonset", "managerError")
		}
	}
}

func (s *Service) WriteEmbeddedThreatRules(ctx context.Context) error {
	return s.WriteEmbeddedThreatRulesToConfigMap(ctx, string(falco.EmbeddedThreatRules))
}

func (s *Service) ClearEmbeddedThreatRules(ctx context.Context) error {
	return s.WriteEmbeddedThreatRulesToConfigMap(ctx, "")
}

// WriteEmbeddedThreatRulesToConfigMap writes the embedded threat detection rules to the kubernetes-agent-falco-rules ConfigMap.
func (s *Service) WriteEmbeddedThreatRulesToConfigMap(ctx context.Context, rules string) error {
	cmName := s.GetFalcoRulesConfigMapName()
	cm, err := s.kubernetesClientSet.CoreV1().ConfigMaps(s.GetAgentNamespace()).Get(ctx, cmName, v1.GetOptions{})
	if err != nil {
		return fmt.Errorf("error getting falco rules configmap %q: %w", cmName, err)
	}

	if cm.Data == nil {
		cm.Data = make(map[string]string)
	}
	cm.Data[threatDetectionRulesKey] = rules

	if _, err := s.kubernetesClientSet.CoreV1().ConfigMaps(s.GetAgentNamespace()).Update(ctx, cm, v1.UpdateOptions{}); err != nil {
		return fmt.Errorf("error updating falco rules configmap %q: %w", cmName, err)
	}
	return nil
}

// rulesChangedFromHeartbeat decides whether the enabled-rules list should be rewritten.
// next == nil means the server couldn't load rules this beat — keep current state.
// Otherwise rewrite only if the lists differ.
func rulesChangedFromHeartbeat(current []string, next *[]string) bool {
	if next == nil {
		return false
	}
	return !slices.Equal(current, *next)
}

// exceptionsChangedFromHeartbeat decides whether the exceptions list should be rewritten.
// next == nil means the server couldn't load exceptions this beat — keep current state.
// Otherwise rewrite only if the lists differ.
func exceptionsChangedFromHeartbeat(current []models.ThreatDetectionException, next *[]models.ThreatDetectionException) bool {
	if next == nil {
		return false
	}
	return !slices.EqualFunc(current, *next, models.ThreatDetectionExceptionEqual)
}
