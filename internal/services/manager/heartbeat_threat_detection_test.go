package manager

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"aikidoSec.kubernetesAgent/internal/falco"
	"aikidoSec.kubernetesAgent/internal/services/logger"
	"aikidoSec.kubernetesAgent/pkg/models"
	"aikidoSec.kubernetesAgent/pkg/throttle"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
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
				Labels: map[string]string{
					"app.kubernetes.io/version": "0.43.0",
					"helm.sh/chart":             "falco-9.2.1",
				},
			},
			Spec: appsv1.DaemonSetSpec{
				Template: corev1.PodTemplateSpec{
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{Name: "falco", Image: "public.ecr.aws/aikido-cloud/falco:0.43.0"}},
					},
				},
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
		"", "", "", 0, false, "", testDSName,
	)
	state.SetChartsRuntimeDetectionEnabled(setup.chartsEnabled)
	state.SetRuntimeDetectionSetupFailed(setup.setupFailed)
	state.SetThreatDetectionEnabled(setup.initiallyEnabled)
	state.SetEnabledThreatRules(setup.initialRules)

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

func TestHandleThreatDetectionHeartbeatVersionedDefaults(t *testing.T) {
	ctx := context.Background()
	setup := heartbeatTestSetup{chartsEnabled: true, initiallyEnabled: true}
	svc, client := newServiceForHeartbeatTest(t, setup)
	rule := "Read sensitive file untrusted"
	exception := func(id int64, name string) models.ThreatDetectionException {
		return models.ThreatDetectionException{
			ID: id, Name: name, RuleNames: []string{rule},
			Conditions: []models.ExceptionCondition{{Field: "proc.name", Operator: "=", Value: name}},
		}
	}
	current := exception(-1, "current-default")
	stale := exception(-1, "stale-default")
	account := exception(1, "account-exception")

	handle := func(customer *[]models.ThreatDetectionException, defaults *models.VersionedThreatExceptions) {
		svc.handleThreatDetectionHeartbeat(ctx, models.ThreatDetectionHeartbeat{
			Enabled: true, Exceptions: customer, DefaultExceptions: defaults,
		})
	}
	assertConfig := func(exceptions ...models.ThreatDetectionException) {
		t.Helper()
		got := getCMKey(t, client, svc.GetFalcoRulesConfigMapName(), threatDetectionExceptionsKey)
		if want := buildExceptionsYAML(exceptions); got != want {
			t.Fatalf("exceptions config = %q, want %q", got, want)
		}
	}
	assertStoredVersion := func(want int64) {
		t.Helper()
		raw := getCMKey(t, client, svc.GetFalcoRulesConfigMapName(), defaultThreatExceptionsKey)
		var stored models.VersionedThreatExceptions
		if err := json.Unmarshal([]byte(raw), &stored); err != nil {
			t.Fatalf("decode defaults from ConfigMap data: %v", err)
		}
		if stored.Version != want {
			t.Fatalf("stored defaults version = %d, want %d", stored.Version, want)
		}
	}
	handle(ptrOf([]models.ThreatDetectionException{}), &models.VersionedThreatExceptions{
		Version: 2, Exceptions: []models.ThreatDetectionException{current},
	})
	assertConfig(current)
	assertStoredVersion(2)

	// A fresh agent must still reject stale defaults, but accept the account exception.
	fresh, _ := newServiceForHeartbeatTest(t, setup)
	fresh.kubernetesClientSet = client
	svc = fresh
	handle(ptrOf([]models.ThreatDetectionException{account}), &models.VersionedThreatExceptions{
		Version: 1, Exceptions: []models.ThreatDetectionException{stale},
	})
	assertConfig(account, current)

	// A version-only change should not restart Falco.
	client.ClearActions()
	handle(nil, &models.VersionedThreatExceptions{
		Version: 3, Exceptions: []models.ThreatDetectionException{current},
	})
	assertConfig(account, current)
	assertStoredVersion(3)
	for _, action := range client.Actions() {
		if action.Matches("update", "daemonsets") {
			t.Fatal("version-only change restarted Falco")
		}
	}

	// A failed customer read still allows a defaults update, using the last known customer list.
	handle(nil, &models.VersionedThreatExceptions{
		Version: 4, Exceptions: []models.ThreatDetectionException{},
	})
	assertConfig(account)
}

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

func TestHandleThreatDetectionHeartbeat_ThrottleLimits(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	fields := map[string]any{"k8s.ns.name": "default", "k8s.pod.name": "pod"}

	tests := []struct {
		name        string
		throttle    *models.ThrottleHeartbeat
		wantAllowed bool
	}{
		{"an override applies to the proxy's throttler", &models.ThrottleHeartbeat{RefillPerMinute: ptrOf(60.0)}, true},
		{"a null throttle keeps the current limits", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, _ := newServiceForHeartbeatTest(t, heartbeatTestSetup{chartsEnabled: true, initiallyEnabled: true})
			throttler := throttle.New(slog.New(slog.DiscardHandler), throttle.Options{Burst: 1, RefillPerMinute: 1, MaxKeys: 10})
			svc.falcoProxy = falco.NewProxy(nil, 0, nil, nil, []falco.Route{{Throttle: throttler}})
			throttler.Allow(start, "rule", "node", fields)

			svc.handleThreatDetectionHeartbeat(context.Background(), models.ThreatDetectionHeartbeat{Enabled: true, Throttle: tt.throttle})

			if got := throttler.Allow(start.Add(time.Second), "rule", "node", fields); got != tt.wantAllowed {
				t.Fatalf("event one second later: got allowed=%v, want %v", got, tt.wantAllowed)
			}
		})
	}
}
