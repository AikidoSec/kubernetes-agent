package manager

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"aikidoSec.kubernetesAgent/internal/controllers"
	"aikidoSec.kubernetesAgent/internal/controllers/arc"
	"aikidoSec.kubernetesAgent/internal/controllers/argoproj"
	"aikidoSec.kubernetesAgent/internal/controllers/elbv2"
	"aikidoSec.kubernetesAgent/internal/controllers/istio"
	"aikidoSec.kubernetesAgent/internal/controllers/keda"
	"aikidoSec.kubernetesAgent/internal/controllers/kong"
	"aikidoSec.kubernetesAgent/internal/controllers/openshift"
	"aikidoSec.kubernetesAgent/internal/controllers/traefik"
	"aikidoSec.kubernetesAgent/internal/predicates"
	"aikidoSec.kubernetesAgent/pkg/batchclient"
	"aikidoSec.kubernetesAgent/pkg/models"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/manager"
)

// builtinMonitoredResources are watched by the agent regardless of the server-provided
// list.
var builtinMonitoredResources = []schema.GroupVersionKind{
	// Core ("" group)
	{Group: "", Version: "v1", Kind: "Pod"},
	{Group: "", Version: "v1", Kind: "Endpoints"},
	{Group: "", Version: "v1", Kind: "Service"},
	{Group: "", Version: "v1", Kind: "Namespace"},
	{Group: "", Version: "v1", Kind: "Node"},
	{Group: "", Version: "v1", Kind: "ServiceAccount"},
	{Group: "", Version: "v1", Kind: "ConfigMap"},
	{Group: "", Version: "v1", Kind: "PersistentVolume"},
	{Group: "", Version: "v1", Kind: "PersistentVolumeClaim"},

	// apps
	{Group: "apps", Version: "v1", Kind: "Deployment"},
	{Group: "apps", Version: "v1", Kind: "DaemonSet"},
	{Group: "apps", Version: "v1", Kind: "StatefulSet"},
	{Group: "apps", Version: "v1", Kind: "ReplicaSet"},

	// rbac.authorization.k8s.io
	{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "Role"},
	{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "RoleBinding"},
	{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRole"},
	{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRoleBinding"},

	// networking.k8s.io
	{Group: "networking.k8s.io", Version: "v1", Kind: "NetworkPolicy"},
	{Group: "networking.k8s.io", Version: "v1", Kind: "Ingress"},
	{Group: "networking.k8s.io", Version: "v1", Kind: "IngressClass"},

	// gateway.networking.k8s.io
	{Group: "gateway.networking.k8s.io", Version: "v1", Kind: "Gateway"},
	{Group: "gateway.networking.k8s.io", Version: "v1", Kind: "HTTPRoute"},

	// route.openshift.io
	{Group: "route.openshift.io", Version: "v1", Kind: "Route"},

	// operator.openshift.io
	{Group: "operator.openshift.io", Version: "v1", Kind: "IngressController"},

	// batch
	{Group: "batch", Version: "v1", Kind: "Job"},
	{Group: "batch", Version: "v1", Kind: "CronJob"},

	// storage.k8s.io
	{Group: "storage.k8s.io", Version: "v1", Kind: "StorageClass"},

	// discovery.k8s.io
	{Group: "discovery.k8s.io", Version: "v1", Kind: "EndpointSlice"},

	// autoscaling
	{Group: "autoscaling", Version: "v2", Kind: "HorizontalPodAutoscaler"},
}

// mergeMonitoredResources returns the server-provided resources followed by any built-in
// resources not already present, de-duplicated by GVK so a resource still sent by the
// server is not watched twice.
func mergeMonitoredResources(serverResources, builtin []schema.GroupVersionKind) []schema.GroupVersionKind {
	seen := make(map[string]struct{}, len(serverResources)+len(builtin))
	merged := make([]schema.GroupVersionKind, 0, len(serverResources)+len(builtin))
	add := func(resources []schema.GroupVersionKind) {
		for _, gvk := range resources {
			key := gvk.String()
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			merged = append(merged, gvk)
		}
	}
	add(serverResources)
	add(builtin)
	return merged
}

// setupControllers discovers available cluster resources, checks RBAC permissions, and
// creates a controller for every GVK the agent is configured to watch.
func (s *Service) setupControllers(ctx context.Context, runtimeManager manager.Manager, hb models.HeartbeatResponse, assetsClient *batchclient.BatchClient) error {
	watcherOptions := controller.Options{
		CacheSyncTimeout: s.GetControllerCacheSyncTimeout(),
	}

	// Get the available resources from the Kubernetes API server.
	_, serverResources, err := s.kubernetesClientSet.Discovery().ServerGroupsAndResources()
	if err != nil {
		if !discovery.IsGroupDiscoveryFailedError(err) {
			s.logger.ReportError(ctx, err, "error getting server resources", "managerError")
		}
	}

	// Build a map of available GVKs in the cluster for quick lookup.
	// This is used to skip setting up watchers for resources that are not available in the cluster.
	serverResourcesGVKs := make(map[string]struct{})
	for _, apiResourceList := range serverResources {
		for _, apiResource := range apiResourceList.APIResources {
			gv, err := schema.ParseGroupVersion(apiResourceList.GroupVersion)
			if err != nil {
				s.logger.ReportError(ctx, err, "error parsing group version", "managerError")
				continue
			}
			gvk := schema.GroupVersionKind{Group: gv.Group, Version: gv.Version, Kind: apiResource.Kind}
			serverResourcesGVKs[gvk.String()] = struct{}{}
		}
	}

	agentClusterRole, err := s.kubernetesClientSet.RbacV1().ClusterRoles().Get(ctx, s.GetAgentName(), v1.GetOptions{})
	if err != nil {
		s.logger.ReportError(ctx, err, "error getting agent cluster role", "managerError")
		return fmt.Errorf("error getting agent cluster role: %w", err)
	}

	restMapper := runtimeManager.GetRESTMapper()
	nsFilter := predicates.NewNamespaceFilter(s.logger, hb.Cluster.ExcludedNamespaces, hb.Cluster.IncludedNamespaces)

	for _, v := range mergeMonitoredResources(hb.MonitoredResources, builtinMonitoredResources) {
		createController, err := s.shouldCreateController(serverResourcesGVKs, v, restMapper, agentClusterRole)
		if err != nil {
			s.logger.ReportError(ctx, err, "error checking if controller should be created", "managerError")
			return fmt.Errorf("error checking if controller should be created: %w", err)
		}
		if !createController {
			continue
		}

		watcherSelector := models.WatcherSelector{
			GroupVersionKind: v,
			NamespaceFilter:  nsFilter,
		}

		if err = (&controllers.Watcher{
			Logger:       s.logger,
			Client:       runtimeManager.GetClient(),
			Scheme:       runtimeManager.GetScheme(),
			Watched:      watcherSelector,
			OutputClient: assetsClient,
			AgentState:   s.AgentState,
			Transformer:  s.transformer,
		}).SetupWithManager(runtimeManager, watcherOptions); err != nil {
			s.logger.ReportError(ctx, err, "error creating new watcher", "managerError")
			return fmt.Errorf("error creating watcher (%s): %w", v.String(), err)
		}

		s.logger.LogInfo("watcher set up", "asset_type", v.String())
	}

	type vendorController struct {
		gvk     schema.GroupVersionKind
		logName string
		setup   func() error
	}

	vendorControllers := []vendorController{
		{
			gvk:     openshift.ImageContentSourcePolicyGVK,
			logName: "ImageContentSourcePolicy",
			setup: func() error {
				s.SetImageMappingEnabled(true)
				return (&openshift.ImageContentSourcePolicyController{
					AgentState: s.AgentState,
					Logger:     s.logger,
					Client:     runtimeManager.GetClient(),
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     openshift.ImageDigestMirrorSetGVK,
			logName: "ImageDigestMirrorSet",
			setup: func() error {
				s.SetImageMappingEnabled(true)
				return (&openshift.ImageDigestMirrorSetController{
					AgentState: s.AgentState,
					Logger:     s.logger,
					Client:     runtimeManager.GetClient(),
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     openshift.ImageTagMirrorSetGVK,
			logName: "ImageTagMirrorSet",
			setup: func() error {
				s.SetImageMappingEnabled(true)
				return (&openshift.ImageTagMirrorSetController{
					AgentState: s.AgentState,
					Logger:     s.logger,
					Client:     runtimeManager.GetClient(),
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     traefik.IngressRouteGVK,
			logName: "IngressRoute",
			setup: func() error {
				return (&traefik.IngressRouteController{
					Logger:          s.logger,
					Client:          runtimeManager.GetClient(),
					OutputClient:    assetsClient,
					NamespaceFilter: nsFilter,
					Transformer:     s.transformer,
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     kong.KongServiceGVK,
			logName: "KongService",
			setup: func() error {
				return (&kong.KongServiceController{
					Logger:          s.logger,
					Client:          runtimeManager.GetClient(),
					OutputClient:    assetsClient,
					NamespaceFilter: nsFilter,
					Transformer:     s.transformer,
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     kong.KongRouteGVK,
			logName: "KongRoute",
			setup: func() error {
				return (&kong.KongRouteController{
					Logger:          s.logger,
					Client:          runtimeManager.GetClient(),
					OutputClient:    assetsClient,
					NamespaceFilter: nsFilter,
					Transformer:     s.transformer,
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     argoproj.ApplicationGVK,
			logName: "ArgoCD Application",
			setup: func() error {
				return (&argoproj.ApplicationController{
					Controller: argoproj.NewController(runtimeManager.GetClient(), s.logger, assetsClient, nsFilter, s.transformer),
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     argoproj.WorkflowGVK,
			logName: "Argo Workflow",
			setup: func() error {
				return (&argoproj.WorkflowController{
					Controller: argoproj.NewController(runtimeManager.GetClient(), s.logger, assetsClient, nsFilter, s.transformer),
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     argoproj.WorkflowTemplateGVK,
			logName: "Argo WorkflowTemplate",
			setup: func() error {
				return (&argoproj.WorkflowTemplateController{
					Controller: argoproj.NewController(runtimeManager.GetClient(), s.logger, assetsClient, nsFilter, s.transformer),
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     argoproj.ClusterWorkflowTemplateGVK,
			logName: "Argo ClusterWorkflowTemplate",
			setup: func() error {
				return (&argoproj.ClusterWorkflowTemplateController{
					Controller: argoproj.NewController(runtimeManager.GetClient(), s.logger, assetsClient, nsFilter, s.transformer),
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     argoproj.CronWorkflowGVK,
			logName: "Argo CronWorkflow",
			setup: func() error {
				return (&argoproj.CronWorkflowController{
					Controller: argoproj.NewController(runtimeManager.GetClient(), s.logger, assetsClient, nsFilter, s.transformer),
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     argoproj.RolloutGVK,
			logName: "Argo Rollouts Rollout",
			setup: func() error {
				return (&argoproj.RolloutController{
					Controller: argoproj.NewController(runtimeManager.GetClient(), s.logger, assetsClient, nsFilter, s.transformer),
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     elbv2.TargetGroupBindingGVK,
			logName: "AWS TargetGroupBinding",
			setup: func() error {
				return (&elbv2.TargetGroupBindingController{
					Client:          runtimeManager.GetClient(),
					Logger:          s.logger,
					OutputClient:    assetsClient,
					NamespaceFilter: nsFilter,
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     istio.GatewayGVK,
			logName: "Istio Gateway",
			setup: func() error {
				return (&istio.GatewayController{
					Client:          runtimeManager.GetClient(),
					Logger:          s.logger,
					OutputClient:    assetsClient,
					NamespaceFilter: nsFilter,
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     istio.VirtualServiceGVK,
			logName: "Istio VirtualService",
			setup: func() error {
				return (&istio.VirtualServiceController{
					Client:          runtimeManager.GetClient(),
					Logger:          s.logger,
					OutputClient:    assetsClient,
					NamespaceFilter: nsFilter,
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     keda.ScaledJobGVK,
			logName: "ScaledJob",
			setup: func() error {
				return (&keda.ScaledJobController{
					Logger:          s.logger,
					Client:          runtimeManager.GetClient(),
					OutputClient:    assetsClient,
					NamespaceFilter: nsFilter,
					Transformer:     s.transformer,
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     keda.ScaledObjectGVK,
			logName: "ScaledObject",
			setup: func() error {
				return (&keda.ScaledObjectController{
					Logger:          s.logger,
					Client:          runtimeManager.GetClient(),
					OutputClient:    assetsClient,
					NamespaceFilter: nsFilter,
					Transformer:     s.transformer,
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     arc.EphemeralRunnerGVK,
			logName: "GitHub ARC EphemeralRunner",
			setup: func() error {
				return (&arc.EphemeralRunnerController{
					Controller: arc.NewController(runtimeManager.GetClient(), s.logger, assetsClient, nsFilter, s.AgentState, s.transformer),
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     arc.AutoscalingListenerGVK,
			logName: "GitHub ARC AutoscalingListener",
			setup: func() error {
				return (&arc.AutoscalingListenerController{
					Controller: arc.NewController(runtimeManager.GetClient(), s.logger, assetsClient, nsFilter, s.AgentState, s.transformer),
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     arc.EphemeralRunnerSetGVK,
			logName: "GitHub ARC EphemeralRunnerSet",
			setup: func() error {
				return (&arc.EphemeralRunnerSetController{
					Controller: arc.NewController(runtimeManager.GetClient(), s.logger, assetsClient, nsFilter, s.AgentState, s.transformer),
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     arc.AutoscalingRunnerSetGVK,
			logName: "GitHub ARC AutoscalingRunnerSet",
			setup: func() error {
				return (&arc.AutoscalingRunnerSetController{
					Controller: arc.NewController(runtimeManager.GetClient(), s.logger, assetsClient, nsFilter, s.AgentState, s.transformer),
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
		{
			gvk:     arc.RunnerGVK,
			logName: "GitHub ARC Runner (summerwind)",
			setup: func() error {
				return (&arc.RunnerController{
					Controller: arc.NewController(runtimeManager.GetClient(), s.logger, assetsClient, nsFilter, s.AgentState, s.transformer),
				}).SetupWithManager(runtimeManager, watcherOptions)
			},
		},
	}

	available := make([]vendorController, 0, len(vendorControllers))
	for _, c := range vendorControllers {
		create, err := s.shouldCreateController(serverResourcesGVKs, c.gvk, restMapper, agentClusterRole)
		if err != nil {
			s.logger.ReportError(ctx, err, "error checking if controller should be created", "managerError")
			return fmt.Errorf("error checking if controller should be created: %w", err)
		}
		if create {
			available = append(available, c)
		}
	}

	probeCtx, cancelProbes := context.WithTimeout(ctx, decodeProbeBudget)
	defer cancelProbes()

	probeErrs := make([]error, len(available))
	slots := make(chan struct{}, decodeProbeConcurrency)
	var probing sync.WaitGroup

	for i, c := range available {
		probing.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; probing.Done() }()
			probeErrs[i] = probeTypedDecode(probeCtx, runtimeManager.GetAPIReader(), runtimeManager.GetScheme(), c.gvk)
		}()
	}
	probing.Wait()

	for i, c := range available {
		if err := probeErrs[i]; err != nil {
			var mismatch *schemaMismatchError
			if errors.As(err, &mismatch) {
				s.logger.ReportError(ctx, err, "skipping "+c.logName+" controller", "managerError", "asset_type", c.gvk.String())
				continue
			}
			s.logger.LogWarning(err, "could not verify "+c.logName+" payload, creating the controller anyway")
		}

		s.logger.LogInfo(c.logName + " is available in the cluster")
		if err := c.setup(); err != nil {
			s.logger.ReportError(ctx, err, "error creating "+c.logName+" controller", "managerError")
			return fmt.Errorf("error creating %s controller: %w", c.logName, err)
		}
	}

	return nil
}
