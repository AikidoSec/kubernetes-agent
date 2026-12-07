package manager

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// restartDeployment fetches the deployment and updates the `kubectl.kubernetes.io/restartedAt` annotation to trigger
// a restart.
func (s *Service) restartDeployment(ctx context.Context, deploymentName string) error {
	if isLocalEnvironment() {
		return nil
	}

	deployment, err := s.kubernetesClientSet.AppsV1().Deployments(s.GetAgentNamespace()).Get(ctx, deploymentName, v1.GetOptions{})
	if err != nil {
		return fmt.Errorf("error getting deployment: %w", err)
	}

	if deployment.Spec.Template.Annotations == nil {
		deployment.Spec.Template.Annotations = map[string]string{}
	}
	deployment.Spec.Template.Annotations["kubectl.kubernetes.io/restartedAt"] = time.Now().Format(time.RFC3339Nano)

	if _, err := s.kubernetesClientSet.AppsV1().Deployments(s.GetAgentNamespace()).Update(ctx, deployment, v1.UpdateOptions{}); err != nil {
		return fmt.Errorf("error updating deployment: %w", err)
	}

	return nil
}

// restartDaemonSet fetches the daemonSet and updates the `kubectl.kubernetes.io/restartedAt` annotation to trigger
// a restart.
func (s *Service) restartDaemonSet(ctx context.Context, dsName string) error {
	if isLocalEnvironment() {
		return nil
	}

	deployment, err := s.kubernetesClientSet.AppsV1().DaemonSets(s.GetAgentNamespace()).Get(ctx, dsName, v1.GetOptions{})
	if err != nil {
		return fmt.Errorf("error getting daemonSet: %w", err)
	}

	if deployment.Spec.Template.Annotations == nil {
		deployment.Spec.Template.Annotations = map[string]string{}
	}
	deployment.Spec.Template.Annotations["kubectl.kubernetes.io/restartedAt"] = time.Now().Format(time.RFC3339Nano)

	if _, err := s.kubernetesClientSet.AppsV1().DaemonSets(s.GetAgentNamespace()).Update(ctx, deployment, v1.UpdateOptions{}); err != nil {
		return fmt.Errorf("error updating daemonSet: %w", err)
	}

	return nil
}

// updateAgentVersion updates the agent deployment with a new image version and updates the version labels
func (s *Service) updateAgentVersion(ctx context.Context, newVersion, newDigest string) error {
	if isLocalEnvironment() {
		return nil
	}

	deployment, err := s.kubernetesClientSet.AppsV1().Deployments(s.GetAgentNamespace()).Get(ctx, s.GetAgentName(), v1.GetOptions{})
	if err != nil {
		return fmt.Errorf("error getting agent deployment: %w", err)
	}

	if len(deployment.Spec.Template.Spec.Containers) == 0 {
		return fmt.Errorf("no containers found for deployment: %s", deployment.Name)
	}

	newImage, err := s.BuildUpdatedImage(deployment.Spec.Template.Spec.Containers[0].Image, newDigest)
	if err != nil {
		return fmt.Errorf("error building updated image: %w", err)
	}

	deployment.Spec.Template.Spec.Containers[0].Image = newImage
	deployment.Labels["app.kubernetes.io/version"] = newVersion
	deployment.Spec.Template.Labels["app.kubernetes.io/version"] = newVersion

	if _, err := s.kubernetesClientSet.AppsV1().Deployments(s.GetAgentNamespace()).Update(ctx, deployment, v1.UpdateOptions{}); err != nil {
		return fmt.Errorf("update deployment: %w", err)
	}

	// We're setting the agent version to prevent multiple updates of the deployment if the heartbeat interval is
	// shorter than the time it takes for the deployment to roll out
	s.SetAgentVersion(newVersion)
	return nil
}

func (s *Service) BuildUpdatedImage(image, newDigest string) (string, error) {
	imageRef, err := name.ParseReference(image)
	if err != nil {
		return "", fmt.Errorf("error parsing image reference: %w", err)
	}

	if newDigest == "" {
		return "", fmt.Errorf("new digest is empty, cannot build updated image")
	}

	return fmt.Sprintf("%s@%s", imageRef.Context().Name(), newDigest), nil
}

type RunnerInfo struct {
	Version       string `json:"version"`
	ChartsVersion string `json:"charts_version"`
	Image         string `json:"image"`
}

func (s *Service) getDeploymentRunnerInfo(ctx context.Context, ns, deploymentName string) (RunnerInfo, error) {
	if val, ok := os.LookupEnv("ENVIRONMENT"); ok && val == "local" {
		return RunnerInfo{
			Version:       defaultAgentVersion,
			ChartsVersion: defaultAgentVersion,
			Image:         "",
		}, nil
	}

	deployment, err := s.kubernetesClientSet.AppsV1().Deployments(ns).Get(ctx, deploymentName, v1.GetOptions{})
	if err != nil {
		return RunnerInfo{}, fmt.Errorf("error getting deployment: %w", err)
	}

	if len(deployment.Spec.Template.Spec.Containers) == 0 {
		return RunnerInfo{}, fmt.Errorf("no containers found for deployment: %s", deploymentName)
	}

	agentVersion, ok := deployment.Labels["app.kubernetes.io/version"]
	if !ok {
		return RunnerInfo{}, fmt.Errorf("agent version label not found on deployment")
	}

	chartsVersion, ok := deployment.Labels["helm.sh/chart"]
	if !ok {
		return RunnerInfo{}, fmt.Errorf("helm chart version label not found on deployment")
	}

	var containerImage string
	if len(deployment.Spec.Template.Spec.Containers) > 0 {
		containerImage = deployment.Spec.Template.Spec.Containers[0].Image
	}

	return RunnerInfo{
		Version:       agentVersion,
		ChartsVersion: chartsVersion,
		Image:         containerImage,
	}, nil
}

// getDaemonSetRunnerInfo gets the daemonSet details from the API server and extracts the version from the labels
func (s *Service) getDaemonSetRunnerInfo(ctx context.Context, ns, dsName string) (RunnerInfo, error) {
	if val, ok := os.LookupEnv("ENVIRONMENT"); ok && val == "local" {
		return RunnerInfo{
			Version:       defaultAgentVersion,
			ChartsVersion: defaultAgentVersion,
			Image:         "",
		}, nil
	}

	daemonSet, err := s.kubernetesClientSet.AppsV1().DaemonSets(ns).Get(ctx, dsName, v1.GetOptions{})
	if err != nil {
		return RunnerInfo{}, fmt.Errorf("error getting daemonSet: %w", err)
	}

	if len(daemonSet.Spec.Template.Spec.Containers) == 0 {
		return RunnerInfo{}, fmt.Errorf("no containers found for daemonSet: %s", daemonSet)
	}

	agentVersion, ok := daemonSet.Labels["app.kubernetes.io/version"]
	if !ok {
		return RunnerInfo{}, fmt.Errorf("agent version label not found on daemonSet")
	}

	chartsVersion, ok := daemonSet.Labels["helm.sh/chart"]
	if !ok {
		return RunnerInfo{}, fmt.Errorf("helm chart version label not found on daemonSet")
	}

	return RunnerInfo{
		Version:       agentVersion,
		ChartsVersion: chartsVersion,
		Image:         daemonSet.Spec.Template.Spec.Containers[0].Image,
	}, nil
}
