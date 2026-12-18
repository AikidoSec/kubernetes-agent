package manager

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"aikidoSec.kubernetesAgent/internal/services/heartbeat"
	"aikidoSec.kubernetesAgent/internal/services/logger"
	"aikidoSec.kubernetesAgent/pkg/batchclient"
	"aikidoSec.kubernetesAgent/pkg/models"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const (
	testNamespace = "test-ns"
	testDSName    = "test-agent-runtime-detection"
)

type heartbeatTestSetup struct {
	chartsEnabled         bool
	setupFailed           bool
	initiallyEnabled      bool
	initialRules          []string
	initialExceptions     []models.ThreatDetectionException
	initialEmbeddedRules  string // pre-seeded value of 01-threat-detection-rules.yaml
	initialExceptionsYAML string // pre-seeded value of 02-threat-detection-exceptions.yaml
	initialRulesOverride  string // pre-seeded value of rules-override.yaml
}

func newServiceForHeartbeatTest(t *testing.T, setup heartbeatTestSetup) (*Service, *fake.Clientset) {
	t.Helper()

	fakeClient := fake.NewClientset(
		&appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{
				Name:      testDSName,
				Namespace: testNamespace,
				Labels:    map[string]string{"app.kubernetes.io/version": "0.43.0"},
			},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "kubernetes-agent-falco-config", Namespace: testNamespace},
			Data:       map[string]string{"rules-override.yaml": setup.initialRulesOverride},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "kubernetes-agent-falco-rules", Namespace: testNamespace},
			Data: map[string]string{
				"01-threat-detection-rules.yaml":      setup.initialEmbeddedRules,
				"02-threat-detection-exceptions.yaml": setup.initialExceptionsYAML,
			},
		},
	)

	state := models.NewEmptyAgentState()
	state.SetInitialValues(
		"test-agent-pod-abc123", testNamespace, "test-agent",
		"", "", "", 0, false, "", false, testDSName,
	)
	state.SetChartsRuntimeDetectionEnabled(setup.chartsEnabled)
	state.SetRuntimeDetectionSetupFailed(setup.setupFailed)
	state.SetThreatDetectionEnabled(setup.initiallyEnabled)
	state.SetEnabledThreatRules(setup.initialRules)
	state.SetThreatDetectionExceptions(setup.initialExceptions)

	svc := &Service{
		AgentState:          state,
		kubernetesClientSet: fakeClient,
		logger:              logger.NewService(slog.New(slog.NewTextHandler(io.Discard, nil)), nil),
	}
	return svc, fakeClient
}

func getCMKey(t *testing.T, client *fake.Clientset, cmName, key string) string {
	t.Helper()
	cm, err := client.CoreV1().ConfigMaps(testNamespace).Get(context.Background(), cmName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get configmap %q: %v", cmName, err)
	}
	return cm.Data[key]
}

func daemonSetRestarted(t *testing.T, client *fake.Clientset) bool {
	t.Helper()
	ds, err := client.AppsV1().DaemonSets(testNamespace).Get(context.Background(), testDSName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get daemonset %q: %v", testDSName, err)
	}
	_, ok := ds.Spec.Template.Annotations["kubectl.kubernetes.io/restartedAt"]
	return ok
}

func ptrOf[T any](v T) *T { return &v }

func TestHandleThreatDetectionHeartbeat(t *testing.T) {
	ruleA := "Read sensitive file untrusted"
	ruleB := "Write below root"
	oneException := []models.ThreatDetectionException{{
		ID:        1,
		Name:      "suppress myapp",
		RuleNames: []string{ruleA},
		Conditions: []models.ExceptionCondition{
			{Field: "proc.name", Operator: "=", Value: "myapp"},
		},
	}}

	tests := []struct {
		name  string
		setup heartbeatTestSetup
		td    models.ThreatDetectionHeartbeat
		// state assertions
		wantEnabled bool
		wantRules   []string // nil = skip
		// K8s side-effect assertions: nil pointer = skip assertion
		wantRestarted             bool
		wantEmbeddedRulesNonEmpty *bool // true = non-empty written, false = empty/cleared
		wantExceptionsNonEmpty    *bool
	}{
		{
			name:          "charts disabled: early return, no K8s ops regardless of enabled flag",
			setup:         heartbeatTestSetup{chartsEnabled: false},
			td:            models.ThreatDetectionHeartbeat{Enabled: true, Rules: ptrOf([]string{ruleA})},
			wantEnabled:   true, // in-memory state is still updated
			wantRestarted: false,
		},
		{
			name:          "proxy setup failed: early return, no K8s ops even though charts are enabled",
			setup:         heartbeatTestSetup{chartsEnabled: true, setupFailed: true},
			td:            models.ThreatDetectionHeartbeat{Enabled: true, Rules: ptrOf([]string{ruleA})},
			wantEnabled:   true, // in-memory state is still updated
			wantRestarted: false,
		},
		{
			name:                      "enabling (false→true): writes embedded rules, rebuilds override, restarts",
			setup:                     heartbeatTestSetup{chartsEnabled: true, initiallyEnabled: false},
			td:                        models.ThreatDetectionHeartbeat{Enabled: true, Rules: ptrOf([]string{ruleA})},
			wantEnabled:               true,
			wantRules:                 []string{ruleA},
			wantRestarted:             true,
			wantEmbeddedRulesNonEmpty: ptrOf(true),
		},
		{
			name: "disabling (true→false): clears embedded rules, clears exceptions, and restarts",
			setup: heartbeatTestSetup{
				chartsEnabled:         true,
				initiallyEnabled:      true,
				initialRules:          []string{ruleA},
				initialExceptions:     []models.ThreatDetectionException{{ID: 1, Name: "ex", RuleNames: []string{ruleA}, Conditions: []models.ExceptionCondition{{Field: "proc.name", Operator: "=", Value: "myapp"}}}},
				initialEmbeddedRules:  "existing rules content",
				initialExceptionsYAML: "existing exceptions content",
			},
			td:                        models.ThreatDetectionHeartbeat{Enabled: false},
			wantEnabled:               false,
			wantRules:                 []string{},
			wantRestarted:             true,
			wantEmbeddedRulesNonEmpty: ptrOf(false),
			wantExceptionsNonEmpty:    ptrOf(false),
		},
		{
			name:  "enabling (false→true) with exceptions: populates rules, exceptions, and restarts",
			setup: heartbeatTestSetup{chartsEnabled: true, initiallyEnabled: false},
			td: models.ThreatDetectionHeartbeat{
				Enabled:    true,
				Rules:      ptrOf([]string{ruleA}),
				Exceptions: ptrOf(oneException),
			},
			wantEnabled:               true,
			wantRules:                 []string{ruleA},
			wantRestarted:             true,
			wantEmbeddedRulesNonEmpty: ptrOf(true),
			wantExceptionsNonEmpty:    ptrOf(true),
		},
		{
			name: "steady-state disabled: no K8s ops",
			setup: heartbeatTestSetup{
				chartsEnabled:    true,
				initiallyEnabled: false,
			},
			td:            models.ThreatDetectionHeartbeat{Enabled: false},
			wantEnabled:   false,
			wantRules:     []string{},
			wantRestarted: false,
		},
		{
			name: "steady-state enabled, rules changed: updates override and restarts",
			setup: heartbeatTestSetup{
				chartsEnabled:    true,
				initiallyEnabled: true,
				initialRules:     []string{ruleA},
			},
			td:            models.ThreatDetectionHeartbeat{Enabled: true, Rules: ptrOf([]string{ruleA, ruleB})},
			wantEnabled:   true,
			wantRules:     []string{ruleA, ruleB},
			wantRestarted: true,
		},
		{
			name: "steady-state enabled, exceptions changed: updates exceptions and restarts",
			setup: heartbeatTestSetup{
				chartsEnabled:    true,
				initiallyEnabled: true,
				initialRules:     []string{ruleA},
			},
			td: models.ThreatDetectionHeartbeat{
				Enabled:    true,
				Rules:      ptrOf([]string{ruleA}),
				Exceptions: ptrOf(oneException),
			},
			wantEnabled:            true,
			wantRules:              []string{ruleA},
			wantRestarted:          true,
			wantExceptionsNonEmpty: ptrOf(true),
		},
		{
			name: "steady-state enabled, nothing changed: no restart",
			setup: heartbeatTestSetup{
				chartsEnabled:    true,
				initiallyEnabled: true,
				initialRules:     []string{ruleA},
			},
			td: models.ThreatDetectionHeartbeat{
				Enabled:    true,
				Rules:      ptrOf([]string{ruleA}),
				Exceptions: ptrOf([]models.ThreatDetectionException{}),
			},
			wantEnabled:   true,
			wantRules:     []string{ruleA},
			wantRestarted: false,
		},
		{
			name: "steady-state enabled, nil exceptions (server error): no exception change, no restart",
			setup: heartbeatTestSetup{
				chartsEnabled:    true,
				initiallyEnabled: true,
				initialRules:     []string{ruleA},
			},
			td: models.ThreatDetectionHeartbeat{
				Enabled:    true,
				Rules:      ptrOf([]string{ruleA}),
				Exceptions: nil,
			},
			wantEnabled:   true,
			wantRules:     []string{ruleA},
			wantRestarted: false,
		},
		{
			name: "steady-state enabled, nil rules (server error): no rule change, no restart",
			setup: heartbeatTestSetup{
				chartsEnabled:    true,
				initiallyEnabled: true,
				initialRules:     []string{ruleA},
			},
			td: models.ThreatDetectionHeartbeat{
				Enabled: true,
				Rules:   nil,
			},
			wantEnabled:   true,
			wantRules:     []string{ruleA},
			wantRestarted: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.setup.initialRules == nil {
				tt.setup.initialRules = []string{}
			}
			if tt.setup.initialExceptions == nil {
				tt.setup.initialExceptions = []models.ThreatDetectionException{}
			}

			svc, fakeClient := newServiceForHeartbeatTest(t, tt.setup)
			svc.handleThreatDetectionHeartbeat(context.Background(), tt.td)

			if got := svc.IsThreatDetectionEnabled(); got != tt.wantEnabled {
				t.Errorf("IsThreatDetectionEnabled() = %v, want %v", got, tt.wantEnabled)
			}

			if tt.wantRules != nil {
				if got := svc.GetEnabledThreatRules(); !slices.Equal(got, tt.wantRules) {
					t.Errorf("GetEnabledThreatRules() = %v, want %v", got, tt.wantRules)
				}
			}

			if got := daemonSetRestarted(t, fakeClient); got != tt.wantRestarted {
				t.Errorf("daemonset restarted = %v, want %v", got, tt.wantRestarted)
			}

			if tt.wantEmbeddedRulesNonEmpty != nil {
				got := getCMKey(t, fakeClient, "kubernetes-agent-falco-rules", "01-threat-detection-rules.yaml")
				if *tt.wantEmbeddedRulesNonEmpty && got == "" {
					t.Error("expected embedded rules to be written (non-empty), got empty")
				}
				if !*tt.wantEmbeddedRulesNonEmpty && got != "" {
					t.Errorf("expected embedded rules to be cleared (empty), got non-empty content")
				}
			}

			if tt.wantExceptionsNonEmpty != nil {
				got := getCMKey(t, fakeClient, "kubernetes-agent-falco-rules", "02-threat-detection-exceptions.yaml")
				if *tt.wantExceptionsNonEmpty && got == "" {
					t.Error("expected exceptions to be written (non-empty), got empty")
				}
				if !*tt.wantExceptionsNonEmpty && got != "" {
					t.Errorf("expected exceptions to be cleared (empty), got non-empty content")
				}
			}
		})
	}
}

// TestHandleThreatDetectionHeartbeat_DisableClearsRulesOverride verifies that the disable
// path resets rules-override.yaml to the empty (deny-all) state. This is what makes a
// later re-enable safe: there are no stale per-rule enables left over.
func TestHandleThreatDetectionHeartbeat_DisableClearsRulesOverride(t *testing.T) {
	ruleA := "Read sensitive file untrusted"
	ruleB := "Write below root"

	staleOverride, err := buildRulesOverrideYAML([]string{ruleA, ruleB})
	if err != nil {
		t.Fatalf("buildRulesOverrideYAML: %v", err)
	}
	emptyOverride, err := buildRulesOverrideYAML([]string{})
	if err != nil {
		t.Fatalf("buildRulesOverrideYAML: %v", err)
	}

	svc, fakeClient := newServiceForHeartbeatTest(t, heartbeatTestSetup{
		chartsEnabled:        true,
		initiallyEnabled:     true,
		initialRules:         []string{ruleA, ruleB},
		initialRulesOverride: staleOverride,
	})

	svc.handleThreatDetectionHeartbeat(context.Background(), models.ThreatDetectionHeartbeat{Enabled: false})

	got := getCMKey(t, fakeClient, "kubernetes-agent-falco-config", "rules-override.yaml")
	if got != emptyOverride {
		t.Errorf("rules-override.yaml after disable:\ngot:\n%s\nwant:\n%s", got, emptyOverride)
	}
}

func TestHandleThreatDetectionHeartbeat_RetriesFailedSync(t *testing.T) {
	t.Setenv("ENVIRONMENT", "")
	errorLogger := newHeartbeatErrorLogger(t)
	oldRules := []string{"Write below root"}
	newRules := []string{"Read sensitive file untrusted"}
	newExceptions := []models.ThreatDetectionException{{
		ID: 1, Name: "exception", RuleNames: newRules,
		Conditions: []models.ExceptionCondition{{Field: "proc.name", Operator: "=", Value: "myapp"}},
	}}
	oldOverride, err := buildRulesOverrideYAML(oldRules)
	if err != nil {
		t.Fatal(err)
	}
	newOverride, err := buildRulesOverrideYAML(newRules)
	if err != nil {
		t.Fatal(err)
	}
	change := models.ThreatDetectionHeartbeat{Enabled: true, Rules: &newRules, Exceptions: &newExceptions}

	for _, tt := range []struct {
		name, resource, object string
		retry                  models.ThreatDetectionHeartbeat
		revert                 bool
	}{
		{"rules write", "configmaps", "kubernetes-agent-falco-config", change, false},
		{"exceptions write", "configmaps", "kubernetes-agent-falco-rules", change, false},
		{"restart with null fields on retry", "daemonsets", testDSName, models.ThreatDetectionHeartbeat{Enabled: true}, false},
		{"revert after partial write", "configmaps", "kubernetes-agent-falco-rules", models.ThreatDetectionHeartbeat{
			Enabled: true, Rules: &oldRules, Exceptions: ptrOf([]models.ThreatDetectionException{}),
		}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			svc, client := newServiceForHeartbeatTest(t, heartbeatTestSetup{
				chartsEnabled: true, initiallyEnabled: true, initialRules: oldRules, initialRulesOverride: oldOverride,
			})
			svc.logger = errorLogger
			failNextUpdate(client, tt.resource, tt.object)

			svc.handleThreatDetectionHeartbeat(ctx, change)
			if !slices.Equal(svc.GetEnabledThreatRules(), oldRules) || len(svc.GetThreatDetectionExceptions()) != 0 {
				t.Fatal("rules or exceptions committed after failed sync")
			}
			if daemonSetRestarted(t, client) {
				t.Fatal("DaemonSet restarted despite failed sync")
			}
			wantRules, wantExceptions, wantOverride := newRules, newExceptions, newOverride
			if tt.revert {
				if got := getCMKey(t, client, svc.GetFalcoConfigMapName(), rulesOverrideKey); got != newOverride {
					t.Fatalf("expected partial rules update before revert, got %q", got)
				}
				wantRules, wantExceptions, wantOverride = oldRules, nil, oldOverride
			}

			svc.handleThreatDetectionHeartbeat(ctx, tt.retry)
			if !slices.Equal(svc.GetEnabledThreatRules(), wantRules) ||
				!slices.EqualFunc(svc.GetThreatDetectionExceptions(), wantExceptions, models.ThreatDetectionExceptionEqual) {
				t.Error("retry did not commit the expected rules and exceptions")
			}
			if got := getCMKey(t, client, svc.GetFalcoConfigMapName(), rulesOverrideKey); got != wantOverride {
				t.Errorf("rules override after retry = %q, want %q", got, wantOverride)
			}
			if got, want := getCMKey(t, client, svc.GetFalcoRulesConfigMapName(), threatDetectionExceptionsKey), buildExceptionsYAML(wantExceptions); got != want {
				t.Errorf("exceptions after retry = %q, want %q", got, want)
			}
			if !daemonSetRestarted(t, client) {
				t.Error("retry did not request a DaemonSet restart")
			}

			client.ClearActions()
			svc.handleThreatDetectionHeartbeat(ctx, tt.retry)
			if actions := client.Actions(); len(actions) != 0 {
				t.Errorf("unchanged heartbeat after recovery made %d Kubernetes requests", len(actions))
			}
		})
	}
}

func TestHandleThreatDetectionHeartbeat_RetriesEnableDisable(t *testing.T) {
	t.Setenv("ENVIRONMENT", "")
	errorLogger := newHeartbeatErrorLogger(t)
	for _, tt := range []struct {
		name    string
		enabled bool
	}{{"enable", true}, {"disable", false}} {
		t.Run(tt.name, func(t *testing.T) {
			setup := heartbeatTestSetup{chartsEnabled: true, initiallyEnabled: !tt.enabled}
			if !tt.enabled {
				setup.initialEmbeddedRules = "existing embedded rules"
			}
			svc, client := newServiceForHeartbeatTest(t, setup)
			svc.logger = errorLogger
			failNextUpdate(client, "configmaps", svc.GetFalcoRulesConfigMapName())
			ctx := context.Background()
			td := models.ThreatDetectionHeartbeat{Enabled: tt.enabled}
			svc.handleThreatDetectionHeartbeat(ctx, td)
			if svc.IsThreatDetectionEnabled() != tt.enabled || daemonSetRestarted(t, client) {
				t.Fatal("expected proxy enable flag to change without a rollout after failed write")
			}
			svc.handleThreatDetectionHeartbeat(ctx, td)
			if got := getCMKey(t, client, svc.GetFalcoRulesConfigMapName(), threatDetectionRulesKey); (got != "") != tt.enabled {
				t.Errorf("embedded rules after retry: non-empty = %v, want %v", got != "", tt.enabled)
			}
			if !daemonSetRestarted(t, client) {
				t.Error("retry did not request a DaemonSet restart")
			}
		})
	}
}

func newHeartbeatErrorLogger(t *testing.T) *logger.Service {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "{}")
	}))
	t.Cleanup(server.Close)
	state := models.NewEmptyAgentState()
	heartbeatService := heartbeat.NewService(server.URL, "", time.Second, state)
	if _, err := heartbeatService.SendHeartbeat(context.Background(), models.HeartbeatPayload{}); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	client, err := batchclient.NewBatchClient(log, batchclient.ClientOptions{
		AgentState: state, HeartbeatService: heartbeatService, Endpoint: server.URL, MaxBatch: 1,
		FlushEvery: time.Second, MaxConcurrentRequests: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := client.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return logger.NewService(log, client)
}

func failNextUpdate(client *fake.Clientset, resource, name string) {
	failed := false
	client.PrependReactor("update", resource, func(action k8stesting.Action) (bool, runtime.Object, error) {
		obj := action.(k8stesting.UpdateAction).GetObject().(metav1.Object)
		if !failed && obj.GetName() == name {
			failed = true
			return true, nil, errors.New("transient update failure")
		}
		return false, nil, nil
	})
}
