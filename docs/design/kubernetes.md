# Kubernetes: target deployment

> **Design proposal, not implemented.** This page describes a target design kept for discussion. Nothing on it is served by Egide today, and the design may change before it ships. See the [roadmap](../explanation/roadmap.md) for its status.

Egide has no published Helm chart, no Kubernetes auth method and no shared storage backend selectable by the server yet. This page keeps the target shape of a Kubernetes deployment once those exist: a Helm chart, PostgreSQL as shared storage, several replicas, and a `TokenReview`-based auth method. For what works today, see [Kubernetes deployment](../deployment/kubernetes.md).

## Quick Start with Helm

### Add Repository

```bash
helm repo add nubster https://charts.nubster.com
helm repo update
```

### Install

```bash
helm install egide nubster/egide \
  --namespace egide \
  --create-namespace
```

### With Custom Values

```bash
helm install egide nubster/egide \
  --namespace egide \
  --create-namespace \
  --set replicas=3 \
  --set storage.type=postgresql \
  --set postgresql.enabled=true
```

## Helm Values Reference

> The `storage.type: postgresql` and `postgresql.*` values below describe the target shape once runtime storage selection ships (see [PostgreSQL (StatefulSet)](#postgresql-statefulset) above); `egide-server` always uses its bundled SQLite backend today.

```yaml
# values.yaml
replicaCount: 3

image:
  repository: nubster/egide
  tag: latest
  pullPolicy: Always

service:
  type: ClusterIP
  port: 8200

ingress:
  enabled: true
  className: nginx
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt-prod
  hosts:
    - host: egide.example.com
      paths:
        - path: /
          pathType: Prefix
  tls:
    - secretName: egide-tls
      hosts:
        - egide.example.com

storage:
  type: postgresql

postgresql:
  enabled: true
  auth:
    username: egide
    password: ""  # Set via --set or secret
    database: egide
  primary:
    persistence:
      size: 10Gi

resources:
  requests:
    cpu: 100m
    memory: 256Mi
  limits:
    cpu: 500m
    memory: 512Mi

autoscaling:
  enabled: true
  minReplicas: 3
  maxReplicas: 10
  targetCPUUtilizationPercentage: 70
```

### ServiceAccount

> **Status: planned, not implemented yet.** Egide does not implement a Kubernetes auth method; there is no `TokenReview` integration in the codebase today. This RBAC setup is only needed once that auth method ships. For now, provision service tokens through the REST API and inject them as Kubernetes Secrets (see [Service token provisioning](../../README.md#service-token-provisioning)).

```yaml
# serviceaccount.yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: egide
  namespace: egide
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: egide-tokenreview
rules:
  - apiGroups: ["authentication.k8s.io"]
    resources: ["tokenreviews"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: egide-tokenreview
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: egide-tokenreview
subjects:
  - kind: ServiceAccount
    name: egide
    namespace: egide
```

## PostgreSQL (StatefulSet)

> **Status: planned, not implemented yet.** This section shows a PostgreSQL StatefulSet on its own; `egide-server` has no flag or environment variable to connect to it today (see [Configuration](../getting-started/configuration.md#storage-backend)). Kept here as the target shape for when runtime storage selection ships.

```yaml
# postgres-secret.yaml
apiVersion: v1
kind: Secret
metadata:
  name: egide-secrets
  namespace: egide
type: Opaque
stringData:
  db-password: "your-secure-password"
```

```yaml
# postgresql.yaml
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: egide-postgresql
  namespace: egide
spec:
  serviceName: egide-postgresql
  replicas: 1
  selector:
    matchLabels:
      app: egide-postgresql
  template:
    metadata:
      labels:
        app: egide-postgresql
    spec:
      containers:
        - name: postgresql
          image: postgres:16-alpine
          ports:
            - containerPort: 5432
          env:
            - name: POSTGRES_USER
              value: egide
            - name: POSTGRES_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: egide-secrets
                  key: db-password
            - name: POSTGRES_DB
              value: egide
          volumeMounts:
            - name: data
              mountPath: /var/lib/postgresql/data
  volumeClaimTemplates:
    - metadata:
        name: data
      spec:
        accessModes: ["ReadWriteOnce"]
        resources:
          requests:
            storage: 10Gi
---
apiVersion: v1
kind: Service
metadata:
  name: egide-postgresql
  namespace: egide
spec:
  ports:
    - port: 5432
  selector:
    app: egide-postgresql
  clusterIP: None
```

## High Availability

### Pod Disruption Budget

```yaml
# pdb.yaml
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: egide
  namespace: egide
spec:
  minAvailable: 2
  selector:
    matchLabels:
      app.kubernetes.io/name: egide
```

### Pod Anti-Affinity

Add to deployment spec:

```yaml
spec:
  template:
    spec:
      affinity:
        podAntiAffinity:
          preferredDuringSchedulingIgnoredDuringExecution:
            - weight: 100
              podAffinityTerm:
                labelSelector:
                  matchLabels:
                    app.kubernetes.io/name: egide
                topologyKey: kubernetes.io/hostname
```

### Horizontal Pod Autoscaler

```yaml
# hpa.yaml
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: egide
  namespace: egide
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: egide
  minReplicas: 3
  maxReplicas: 10
  metrics:
    - type: Resource
      resource:
        name: cpu
        target:
          type: Utilization
          averageUtilization: 70
```
