package argoproj

import (
	"context"

	workflowsv1alpha1 "aikidoSec.kubernetesAgent/internal/apis/workflows/v1alpha1"
	"aikidoSec.kubernetesAgent/internal/predicates"
	"github.com/google/uuid"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/controller"
)

var (
	WorkflowGVK                = workflowsv1alpha1.GroupVersion.WithKind("Workflow")
	WorkflowTemplateGVK        = workflowsv1alpha1.GroupVersion.WithKind("WorkflowTemplate")
	ClusterWorkflowTemplateGVK = workflowsv1alpha1.GroupVersion.WithKind("ClusterWorkflowTemplate")
	CronWorkflowGVK            = workflowsv1alpha1.GroupVersion.WithKind("CronWorkflow")
)

type WorkflowController struct{ Controller }

func (r *WorkflowController) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	return r.reconcileObject(ctx, req, WorkflowGVK, &workflowsv1alpha1.Workflow{})
}

func (r *WorkflowController) SetupWithManager(mgr ctrl.Manager, opts controller.Options) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("AikidoSecurityWatcher_"+WorkflowGVK.String()+"_"+uuid.NewString()).
		For(&workflowsv1alpha1.Workflow{}, builder.WithPredicates(predicates.NewGenericPredicate(r.NamespaceFilter))).
		WithOptions(opts).
		Complete(r)
}

type WorkflowTemplateController struct{ Controller }

func (r *WorkflowTemplateController) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	return r.reconcileObject(ctx, req, WorkflowTemplateGVK, &workflowsv1alpha1.WorkflowTemplate{})
}

func (r *WorkflowTemplateController) SetupWithManager(mgr ctrl.Manager, opts controller.Options) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("AikidoSecurityWatcher_"+WorkflowTemplateGVK.String()+"_"+uuid.NewString()).
		For(&workflowsv1alpha1.WorkflowTemplate{}, builder.WithPredicates(predicates.NewGenericPredicate(r.NamespaceFilter))).
		WithOptions(opts).
		Complete(r)
}

type ClusterWorkflowTemplateController struct{ Controller }

func (r *ClusterWorkflowTemplateController) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	return r.reconcileObject(ctx, req, ClusterWorkflowTemplateGVK, &workflowsv1alpha1.ClusterWorkflowTemplate{})
}

func (r *ClusterWorkflowTemplateController) SetupWithManager(mgr ctrl.Manager, opts controller.Options) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("AikidoSecurityWatcher_"+ClusterWorkflowTemplateGVK.String()+"_"+uuid.NewString()).
		For(&workflowsv1alpha1.ClusterWorkflowTemplate{}, builder.WithPredicates(predicates.NewGenericPredicate(r.NamespaceFilter))).
		WithOptions(opts).
		Complete(r)
}

type CronWorkflowController struct{ Controller }

func (r *CronWorkflowController) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	return r.reconcileObject(ctx, req, CronWorkflowGVK, &workflowsv1alpha1.CronWorkflow{})
}

func (r *CronWorkflowController) SetupWithManager(mgr ctrl.Manager, opts controller.Options) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("AikidoSecurityWatcher_"+CronWorkflowGVK.String()+"_"+uuid.NewString()).
		For(&workflowsv1alpha1.CronWorkflow{}, builder.WithPredicates(predicates.NewGenericPredicate(r.NamespaceFilter))).
		WithOptions(opts).
		Complete(r)
}
