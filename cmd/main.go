package main

import (
	"context"
	"crypto/fips140"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"time"

	arcgithubv1alpha1 "aikidoSec.kubernetesAgent/internal/apis/arc/github/v1alpha1"
	arcsummerwindv1alpha1 "aikidoSec.kubernetesAgent/internal/apis/arc/summerwind/v1alpha1"
	elbv2v1beta1 "aikidoSec.kubernetesAgent/internal/apis/elbv2/v1beta1"
	istiov1 "aikidoSec.kubernetesAgent/internal/apis/istio/v1"
	kedav1alpha1 "aikidoSec.kubernetesAgent/internal/apis/keda/v1alpha1"
	kongv1alpha1 "aikidoSec.kubernetesAgent/internal/apis/kong/v1alpha1"
	rolloutv1alpha1 "aikidoSec.kubernetesAgent/internal/apis/rollouts/v1alpha1"
	traefikv1alpha1 "aikidoSec.kubernetesAgent/internal/apis/traefik/v1alpha1"
	workflowsv1alpha1 "aikidoSec.kubernetesAgent/internal/apis/workflows/v1alpha1"
	"aikidoSec.kubernetesAgent/internal/controllers/argoproj"
	"aikidoSec.kubernetesAgent/internal/falco"
	"aikidoSec.kubernetesAgent/internal/format"
	imformercache "aikidoSec.kubernetesAgent/internal/informercache"
	"aikidoSec.kubernetesAgent/internal/services/heartbeat"
	"aikidoSec.kubernetesAgent/internal/services/logger"
	"aikidoSec.kubernetesAgent/internal/services/manager"
	"aikidoSec.kubernetesAgent/internal/transform"
	"aikidoSec.kubernetesAgent/pkg/batchclient"
	"aikidoSec.kubernetesAgent/pkg/config"
	"aikidoSec.kubernetesAgent/pkg/models"
	"aikidoSec.kubernetesAgent/pkg/throttle"

	"github.com/go-logr/logr"
	openshiftconfigv1 "github.com/openshift/api/config/v1"
	operatorv1 "github.com/openshift/api/operator/v1"
	operatorv1alpha1 "github.com/openshift/api/operator/v1alpha1"
	routev1 "github.com/openshift/api/route/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

//nolint:unused
const (
	imageAgentRepository         = "public.ecr.aws/aikido-cloud/kubernetes-agent"
	imageSBOMCollectorRepository = "public.ecr.aws/aikido-cloud/kubernetes-sbom-collector"
	imageFalcoRepository         = "falcosecurity/falco"
)

var scheme = runtime.NewScheme()

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(operatorv1alpha1.Install(scheme))
	utilruntime.Must(openshiftconfigv1.Install(scheme))
	utilruntime.Must(operatorv1.Install(scheme))
	utilruntime.Must(routev1.Install(scheme))
	utilruntime.Must(traefikv1alpha1.AddToScheme(scheme))
	utilruntime.Must(gatewayv1.Install(scheme))
	utilruntime.Must(kongv1alpha1.AddToScheme(scheme))
	utilruntime.Must(argoproj.AddArgoCDToScheme(scheme))
	utilruntime.Must(workflowsv1alpha1.AddToScheme(scheme))
	utilruntime.Must(rolloutv1alpha1.AddToScheme(scheme))
	utilruntime.Must(kedav1alpha1.AddToScheme(scheme))
	utilruntime.Must(istiov1.AddToScheme(scheme))
	utilruntime.Must(elbv2v1beta1.AddToScheme(scheme))
	utilruntime.Must(arcgithubv1alpha1.AddToScheme(scheme))
	utilruntime.Must(arcsummerwindv1alpha1.AddToScheme(scheme))
}

// nolint:gocyclo
func main() {
	var probeAddr, configFile string
	var heartbeatIntervalSeconds int
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.StringVar(&configFile, "config", "/etc/kubernetes-agent/config.yaml", "The path to the configuration file.")
	flag.IntVar(&heartbeatIntervalSeconds, "heartbeat-interval", 30, "The interval in seconds between heartbeats.")
	flag.Parse()

	// Silence controller-runtime logs
	ctrl.SetLogger(logr.New(log.NullLogSink{}))

	ctx := context.Background()
	l := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if fips140.Enabled() {
		l.Info("fips140 mode enabled", "version", fips140.Version())
	}

	// Load the config from the file passed as argument
	cfg, err := config.ParseConfigFromFile(configFile)
	if err != nil {
		l.Error("error loading config", "error", err)
		os.Exit(1)
	}

	agentState := models.NewEmptyAgentState()
	agentState.SetSharedTokenConfig(cfg.SharedToken)

	heartbeatService := heartbeat.NewService(cfg.APIEndpoint, cfg.APIToken, time.Second*time.Duration(heartbeatIntervalSeconds), agentState)

	errorsClient, err := batchclient.NewBatchClient(l, batchclient.ClientOptions{
		Endpoint:              cfg.APIEndpoint + "/api/errors",
		MaxBatch:              1000,
		FlushEvery:            time.Second * 10,
		MaxConcurrentRequests: 10,
		CompressionEnabled:    true,
		Token:                 cfg.APIToken,
		HeartbeatService:      heartbeatService,
		AgentState:            agentState,
	})
	if err != nil {
		l.Error("error creating batch client", "error", err)
		os.Exit(1)
	}
	loggerService := logger.NewService(l, errorsClient)
	defer loggerService.Close(ctx)

	envCfg, err := config.ParseEnvironmentConfigs()
	if err != nil {
		loggerService.ReportError(ctx, err, "error parsing environment configs", "agentSetupError")
		os.Exit(1)
	}

	agentService, err := manager.NewService(ctx, agentState, manager.Options{
		Logger:                            loggerService,
		AgentNamespace:                    envCfg.Namespace,
		AgentName:                         envCfg.AgentName,
		FalcoDaemonSetName:                envCfg.FalcoDaemonSetName,
		ConfigSecretName:                  envCfg.ConfigSecretName,
		AgentPodName:                      envCfg.AgentPodName,
		APIToken:                          cfg.APIToken,
		APIEndpoint:                       cfg.APIEndpoint,
		HeartbeatService:                  heartbeatService,
		ControllerCacheSyncTimeout:        envCfg.ControllerCacheSyncTimeout,
		IsSBOMCollectorRunningAsDaemonSet: envCfg.RunSBOMCollectorAsDaemonSet,
		AutoUpdateEnabled:                 envCfg.AutoUpdateEnabled,
		Transformer:                       transform.New(envCfg.MetadataTransforms),
	})
	if err != nil {
		loggerService.ReportError(ctx, err, "error creating agent service", "agentSetupError")
		os.Exit(1)
	}

	agentStartTime := time.Now()
	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		HealthProbeBindAddress: probeAddr,
		Metrics:                metricsserver.Options{BindAddress: fmt.Sprintf(":%d", envCfg.MetricsPort)},
		Cache: cache.Options{
			DefaultTransform: func(obj any) (any, error) {
				metaObj, err := meta.Accessor(obj)
				if err != nil {
					return obj, nil
				}

				annotations := metaObj.GetAnnotations()
				if annotations != nil {
					// Remove `kubectl.kubernetes.io/last-applied-configuration` annotation
					delete(annotations, "kubectl.kubernetes.io/last-applied-configuration")
					metaObj.SetAnnotations(annotations)
				}

				// Remove managed fields
				if metaObj.GetManagedFields() != nil {
					metaObj.SetManagedFields(nil)
				}

				// Remove data from ConfigMaps that should not be cached or sent in payloads.
				if cm, ok := obj.(*corev1.ConfigMap); ok {
					format.FormatConfigMap(cm)
				}

				// Strip terminal Jobs created more than 5 days ago.
				if job, ok := obj.(*batchv1.Job); ok {
					if job.CreationTimestamp.Time.Before(agentStartTime.AddDate(0, 0, -5)) {
						return imformercache.StripJob(job), nil
					}
				}

				if pod, ok := obj.(*corev1.Pod); ok {
					// Skip caching Pods that are in Succeeded or Failed phase
					if (pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed) && pod.DeletionTimestamp.IsZero() && pod.CreationTimestamp.Time.Before(agentStartTime) {

						lastContainerFinishedAt := time.Time{}
						for _, status := range pod.Status.ContainerStatuses {
							if status.State.Terminated == nil {
								lastContainerFinishedAt = time.Time{}
								break
							}

							if status.State.Terminated.FinishedAt.IsZero() {
								lastContainerFinishedAt = time.Time{}
								break
							}

							if status.State.Terminated.FinishedAt.After(lastContainerFinishedAt) {
								lastContainerFinishedAt = status.State.Terminated.FinishedAt.Time
							}
						}

						// Only strip Pods that completed before the collector started based on the latest container that was terminated
						if !lastContainerFinishedAt.IsZero() && lastContainerFinishedAt.Before(agentStartTime) {
							return imformercache.StripPod(pod), nil
						}
					}
				}
				return obj, nil
			},
		},
	})
	if err != nil {
		loggerService.ReportError(ctx, err, "error creating manager", "agentSetupError")
		os.Exit(1)
	}

	// RuntimeDetectionEnabled is a static Helm flag that controls whether runtime detection
	// infrastructure is deployed (Falco DaemonSet subchart + proxy HTTP server). The per-cluster
	// DB flag (resp.ThreatDetection.Enabled) is a runtime on/off switch within an already
	// deployed setup — it cannot activate threat detection if the Helm flag is false.
	if envCfg.RuntimeDetectionEnabled {
		// Best-effort setup: on any failure, disable only runtime detection and keep the rest of the
		// agent (SBOM collection, scanning) running.
		setupRuntimeDetection := func() error {
			if cfg.RuntimeDetectionEndpoint == "" {
				derived, err := config.DeriveRuntimeDetectionEndpoint(cfg.APIEndpoint)
				if err != nil {
					return fmt.Errorf("runtimeDetectionEndpoint is not set and could not be derived from apiEndpoint: %w", err)
				}
				cfg.RuntimeDetectionEndpoint = derived
			}
			threatBatchClient, err := batchclient.NewBatchClient(l, batchclient.ClientOptions{
				Endpoint:              cfg.RuntimeDetectionEndpoint + "/infra/v1/threats",
				MaxBatch:              100, // at most ingest's per-instance burst, so a batch from a full bucket is never cut
				FlushEvery:            time.Second * 10,
				MaxConcurrentRequests: 5,
				MaxSendAttempts:       5,
				BufferSize:            10_000,
				CompressionEnabled:    true,
				Token:                 cfg.APIToken,
				HeartbeatService:      heartbeatService,
				AgentState:            agentState,
			})
			if err != nil {
				return fmt.Errorf("creating threat batch client: %w", err)
			}
			proxy := falco.NewProxy(
				loggerService,
				envCfg.RuntimeDetectionPort,
				agentState,
				[]string{},
				[]falco.Route{
					{
						Tag:       "aikido:threat-detection",
						Client:    threatBatchClient,
						IsEnabled: agentState.IsThreatDetectionEnabled,
						ShouldSkip: func(e falco.Event) bool {
							return !slices.Contains(agentState.GetEnabledThreatRules(), e.Rule)
						},
						Throttle: throttle.New(l, throttle.DefaultOptions),
					},
				},
			)
			agentService.RegisterFalcoProxy(proxy)
			if err := mgr.Add(proxy); err != nil {
				return fmt.Errorf("adding falco event proxy to manager: %w", err)
			}
			return nil
		}
		if err := setupRuntimeDetection(); err != nil {
			agentService.SetRuntimeDetectionSetupFailed(true)
			loggerService.ReportError(ctx, err, "runtime detection disabled; other agent functions (SBOM collection, scanning) are unaffected", "runtimeDetectionSetupError")
		}
	}

	if err := agentService.InitializeAgent(ctx, cfg, mgr, envCfg); err != nil {
		loggerService.ReportError(ctx, err, "error initializing agent", "agentSetupError")
		os.Exit(1)
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		loggerService.ReportError(ctx, err, "error adding healthz check", "agentSetupError")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		loggerService.ReportError(ctx, err, "error adding readyz check", "agentSetupError")
		os.Exit(1)
	}

	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		loggerService.ReportError(ctx, err, "error starting manager", "agentSetupError")
		os.Exit(1)
	}
	agentService.Close(ctx)
}
