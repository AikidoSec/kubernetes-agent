# Kubernetes Agent

The **Kubernetes Agent** runs inside your cluster and listens for Kubernetes resource events.  
It uses the controller-runtime library to create controllers that watch for changes in resources (e.g., Pods, Deployments, Jobs).  
Whenever an event occurs, the agent forwards the details to our backend service for further processing and analysis.

## pre-commit hook set-up

To enforce the commit message format, you should install the [pre-commit](https://pre-commit.com/) tool with pip or homebrew. For every clone (i.e., worktree) of the code, the install command of pre-commit needs to be run to set up the hook correctly.
```bash
brew install pre-commit
pre-commit install
```

---

## Features

- Runs as a lightweight pod inside your Kubernetes cluster
- Watches Kubernetes resources using `controller-runtime` controllers
- Sends create/update/delete events to the backend

## Releases

Production releases require a manually created annotated `vX.Y.Z` tag pointing to a commit on `main`. After its staging image builds finish, create and push the tag:

```bash
git tag -a v1.2.3 <commit-on-main> -m "Release v1.2.3"
git push origin v1.2.3
```

The production workflow validates the tag, promotes the existing standard and FIPS images for that commit, and publishes a GitHub release. It does not create Git tags. Manual workflow dispatch must target an existing release tag, not a branch.

Release-tag creation must be restricted to approved maintainers through a GitHub tag ruleset, without CI-token bypass access. Update and deletion protection alone does not prevent pipelines from creating tags. Do not move release tags; merge fixes to `main` and release a new version.

---

## Local Debugging

You can run the agent locally against your current Kubernetes context (`~/.kube/config`).

### Required Environment Variables

Before running the agent, set the following:

```bash
export POD_NAME="kubernetes-agent-rs001-001"
export AGENT_NAMESPACE="aikido"
export ENVIRONMENT="local"
```

### Config File

The agent expects a config file (YAML) containing authentication and backend information:

```yaml
apiToken: '<your-api-token>'
apiEndpoint: 'http://localhost:8082'
```

Save this file as config.yaml (the name needs to match the `config` parameter send to the program).

### Running Locally

Run the agent with the config file path as a program argument:

```bash
go run cmd/main.go --config=config.yaml
```

## Local Deployment with Minikube

Deploy the agent to a local **Minikube** cluster using a locally built image and the Helm chart.

> Prerequisites: Minikube is installed and running (`minikube start`), Docker is installed.

### 1) Point Docker to Minikube’s Docker daemon
This ensures the image you build is placed **inside** Minikube’s Docker registry, so the cluster can pull it without pushing to a remote registry.

```bash
eval $(minikube docker-env)
```

After this, all docker commands run against the Docker daemon inside the Minikube VM.

### 2) Build the agent image for the cluster
Build (and tag) the container image used by the Helm release. The --platform flag ensures compatibility with the Minikube node’s architecture.

```bash
docker buildx build --platform linux/amd64 -t kubernetes-agent:$imageTag .
```

### 3) Install the chart with your API settings
Use Helm to install the [chart](https://github.com/AikidoSec/helm-charts), passing your API endpoint and token at install time.
This command will create a new namespace called `aikido` if it doesn’t already exist and install the agent components.

```bash
helm install kubernetes-agent ./kubernetes-agent -n aikido \
  --set image.repository=kubernetes-agent:$imageTag \
  --set config.apiEndpoint=$apiEndpoint \
  --set config.apiToken=$apiToken \
  --create-namespace
```

## Testing auto-updates

To test auto-updates with your own Public ECR alias, add these Helm values to the agent release:

```yaml
agent:
  autoUpdate:
    enabled: true
additionalEnvVars:
  - name: ENVIRONMENT
    value: "testing"
  - name: TESTING_REGISTRY
    value: "public.ecr.aws/<test-alias>/"
```

`TESTING_REGISTRY` adds the repository prefix to the agent's auto-update allowlist only when `ENVIRONMENT=testing`. Use the alias prefix with a trailing slash and no repository name. Set `KUBERNETES_TESTING_REGISTRY` to the same prefix on the non-production Kubernetes API so it can resolve the desired digests.
Point the Helm image repository at your test image, for example `public.ecr.aws/<test-alias>/kubernetes-agent`, and set the matching image tag and digest.
