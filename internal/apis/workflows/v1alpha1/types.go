package v1alpha1

import (
	"bytes"
	"encoding/json"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var GroupVersion = schema.GroupVersion{Group: "argoproj.io", Version: "v1alpha1"}

func AddToScheme(scheme *runtime.Scheme) error {
	scheme.AddKnownTypes(GroupVersion,
		&Workflow{}, &WorkflowList{},
		&WorkflowTemplate{}, &WorkflowTemplateList{},
		&ClusterWorkflowTemplate{}, &ClusterWorkflowTemplateList{},
		&CronWorkflow{}, &CronWorkflowList{},
	)
	metav1.AddToGroupVersion(scheme, GroupVersion)
	return nil
}

// WorkflowFields preserves spec and status across Argo Workflows versions.
type WorkflowFields struct {
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              json.RawMessage `json:"spec,omitempty"`
	Status            json.RawMessage `json:"status,omitempty"`
}

func (in *WorkflowFields) deepCopyInto(out *WorkflowFields) {
	in.DeepCopyInto(&out.ObjectMeta)
	out.Spec = bytes.Clone(in.Spec)
	out.Status = bytes.Clone(in.Status)
}

type Workflow struct {
	metav1.TypeMeta `json:",inline"`
	WorkflowFields  `json:",inline"`
}

func (in *Workflow) DeepCopyObject() runtime.Object {
	if in == nil {
		return nil
	}
	out := *in
	in.deepCopyInto(&out.WorkflowFields)
	return &out
}

type WorkflowList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Workflow `json:"items"`
}

func (in *WorkflowList) DeepCopyObject() runtime.Object {
	if in == nil {
		return nil
	}
	out := *in
	in.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]Workflow, len(in.Items))
		copy(out.Items, in.Items)
		for i := range in.Items {
			in.Items[i].deepCopyInto(&out.Items[i].WorkflowFields)
		}
	}
	return &out
}

type WorkflowTemplate struct {
	metav1.TypeMeta `json:",inline"`
	WorkflowFields  `json:",inline"`
}

func (in *WorkflowTemplate) DeepCopyObject() runtime.Object {
	if in == nil {
		return nil
	}
	out := *in
	in.deepCopyInto(&out.WorkflowFields)
	return &out
}

type WorkflowTemplateList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []WorkflowTemplate `json:"items"`
}

func (in *WorkflowTemplateList) DeepCopyObject() runtime.Object {
	if in == nil {
		return nil
	}
	out := *in
	in.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]WorkflowTemplate, len(in.Items))
		copy(out.Items, in.Items)
		for i := range in.Items {
			in.Items[i].deepCopyInto(&out.Items[i].WorkflowFields)
		}
	}
	return &out
}

type ClusterWorkflowTemplate struct {
	metav1.TypeMeta `json:",inline"`
	WorkflowFields  `json:",inline"`
}

func (in *ClusterWorkflowTemplate) DeepCopyObject() runtime.Object {
	if in == nil {
		return nil
	}
	out := *in
	in.deepCopyInto(&out.WorkflowFields)
	return &out
}

type ClusterWorkflowTemplateList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ClusterWorkflowTemplate `json:"items"`
}

func (in *ClusterWorkflowTemplateList) DeepCopyObject() runtime.Object {
	if in == nil {
		return nil
	}
	out := *in
	in.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]ClusterWorkflowTemplate, len(in.Items))
		copy(out.Items, in.Items)
		for i := range in.Items {
			in.Items[i].deepCopyInto(&out.Items[i].WorkflowFields)
		}
	}
	return &out
}

type CronWorkflow struct {
	metav1.TypeMeta `json:",inline"`
	WorkflowFields  `json:",inline"`
}

func (in *CronWorkflow) DeepCopyObject() runtime.Object {
	if in == nil {
		return nil
	}
	out := *in
	in.deepCopyInto(&out.WorkflowFields)
	return &out
}

type CronWorkflowList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []CronWorkflow `json:"items"`
}

func (in *CronWorkflowList) DeepCopyObject() runtime.Object {
	if in == nil {
		return nil
	}
	out := *in
	in.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]CronWorkflow, len(in.Items))
		copy(out.Items, in.Items)
		for i := range in.Items {
			in.Items[i].deepCopyInto(&out.Items[i].WorkflowFields)
		}
	}
	return &out
}
