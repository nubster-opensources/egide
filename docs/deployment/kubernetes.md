# Kubernetes Deployment

Deploy a single Egide instance on Kubernetes with plain manifests.

> Egide has no published Helm chart and runs as a single replica today: its SQLite storage cannot be shared between pods. A Helm chart, shared PostgreSQL storage and multiple replicas are part of the [target deployment](../design/kubernetes.md), not of this guide.

## Prerequisites

- Kubernetes 1.25+
- kubectl configured
- A `StorageClass` that provisions `ReadWriteOnce` volumes
- A CNI that enforces `NetworkPolicy`

## Manual Deployment

### Namespace

```yaml
# namespace.yaml
apiVersion: v1
kind: Namespace
metadata:
  name: egide
  labels:
    app.kubernetes.io/name: egide
```

### Persistent Volume Claim

```yaml
# pvc.yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: egide-data
  namespace: egide
spec:
  accessModes: ["ReadWriteOnce"]
  resources:
    requests:
      storage: 10Gi
```

### Deployment

> **Initialize before you expose.** Initialization requires a bootstrap token, but traffic is still cleartext until encrypted transport ships, so keep the safe exposure order as defense in depth. Apply a default-deny `NetworkPolicy` to the namespace and do not create an `Ingress` or a `LoadBalancer` Service until the instance is initialized and unsealed through `kubectl port-forward`. See the [bootstrap trust boundary](../security/model.md#bootstrap-trust-boundary).

```yaml
# deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: egide
  namespace: egide
  labels:
    app.kubernetes.io/name: egide
spec:
  replicas: 1
  strategy:
    type: Recreate
  selector:
    matchLabels:
      app.kubernetes.io/name: egide
  template:
    metadata:
      labels:
        app.kubernetes.io/name: egide
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        fsGroup: 1000
      containers:
        - name: egide
          image: nubster/egide:latest
          imagePullPolicy: Always
          ports:
            - name: http
              containerPort: 8200
              protocol: TCP
          env:
            - name: EGIDE_DATA_DIR
              value: /var/lib/egide
            - name: EGIDE_BIND_ADDRESS
              value: 0.0.0.0:8200
            - name: EGIDE_BOOTSTRAP_TOKEN_FILE
              value: /etc/egide/bootstrap/token
          volumeMounts:
            - name: data
              mountPath: /var/lib/egide
            - name: bootstrap-token
              mountPath: /etc/egide/bootstrap
              readOnly: true
          livenessProbe:
            httpGet:
              path: /v1/sys/health
              port: 8200
            initialDelaySeconds: 30
            periodSeconds: 10
          readinessProbe:
            httpGet:
              path: /v1/sys/health
              port: 8200
            initialDelaySeconds: 5
            periodSeconds: 5
          resources:
            requests:
              cpu: 100m
              memory: 256Mi
            limits:
              cpu: 500m
              memory: 512Mi
      volumes:
        - name: data
          persistentVolumeClaim:
            claimName: egide-data
        - name: bootstrap-token
          secret:
            secretName: egide-bootstrap-token
```

Create the `egide-bootstrap-token` Secret before applying this manifest (see [Initialize](#initialize)), otherwise the pod stays in `ContainerCreating`.

> Run exactly one replica. `egide-server` stores its data in SQLite files on the mounted volume, so two pods must never share it: `replicas: 1` and the `Recreate` strategy guarantee that the old pod stops before the new one starts. Several replicas need a shared storage backend, which the server cannot select yet (see the [target deployment](../design/kubernetes.md)).

### Service

```yaml
# service.yaml
apiVersion: v1
kind: Service
metadata:
  name: egide
  namespace: egide
  labels:
    app.kubernetes.io/name: egide
spec:
  type: ClusterIP
  ports:
    - port: 8200
      targetPort: http
      protocol: TCP
      name: http
  selector:
    app.kubernetes.io/name: egide
```

### Ingress

```yaml
# ingress.yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: egide
  namespace: egide
  annotations:
    kubernetes.io/ingress.class: nginx
    cert-manager.io/cluster-issuer: letsencrypt-prod
spec:
  tls:
    - hosts:
        - egide.example.com
      secretName: egide-tls
  rules:
    - host: egide.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: egide
                port:
                  number: 8200
```

### NetworkPolicy

Deny all ingress traffic to Egide by default. Until the instance is initialized and unsealed, reach it only through `kubectl port-forward`. Afterwards, allow only your ingress controller and the namespaces of consuming applications.

```yaml
# networkpolicy.yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: egide-default-deny
  namespace: egide
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: egide
  policyTypes:
    - Ingress
  ingress: []
```

Create the `Ingress` above, and widen this policy, only after initialization.

## Operations

### Initialize

Provide the bootstrap token as a `Secret`, so that it is known before the pod starts and survives restarts. Generate one with the CLI and pipe it, so the token never appears in a command line (or `echo "egb_$(openssl rand -hex 32)"`):

```bash
egide operator bootstrap-token | kubectl create secret generic egide-bootstrap-token -n egide \
  --from-file=token=/dev/stdin
```

The Deployment above mounts it read-only at `/etc/egide/bootstrap` and points the server at it with `EGIDE_BOOTSTRAP_TOKEN_FILE=/etc/egide/bootstrap/token`. The server never modifies that file, and ignores it once the instance is initialized.

Then initialize through a port-forward, from the operator workstation, before any `Ingress` exists:

```bash
kubectl port-forward -n egide svc/egide 8200:8200
kubectl get secret egide-bootstrap-token -n egide -o jsonpath='{.data.token}' | base64 -d | egide operator init
```

Without `EGIDE_BOOTSTRAP_TOKEN_FILE`, the server writes a fresh token to `<data_dir>/bootstrap-token` instead, regenerated on every start until initialization.

### Unseal

```bash
kubectl exec -it -n egide deploy/egide -- egide operator unseal
```

### View Logs

```bash
kubectl logs -n egide -l app.kubernetes.io/name=egide -f
```

### Port Forward (Debug)

```bash
kubectl port-forward -n egide svc/egide 8200:8200
```

## Next Steps

- [Binary Installation](./binary.md)
- [Production Checklist](./production-checklist.md)
- [Authentication](../concepts/authentication.md)
