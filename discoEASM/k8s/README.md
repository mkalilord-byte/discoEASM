# Kubernetes deployment

The manifests provide a single-replica PostgreSQL and Redis StatefulSet, FastAPI backend, Celery worker and React/Nginx frontend. They are a starting point for the later cluster lab, not a production-ready HA topology. PersistentVolumeClaims require a working StorageClass. Build and publish the two images, then replace the image names/tags in the deployments.

## Build images

From the repository's `discoEASM/` directory:

```bash
docker build -t discoeasm-backend:dev ./backend
docker build -t discoeasm-frontend:dev ./frontend
```

Make those images available to the Kubernetes nodes (local image import for a single-node lab or a private registry for a multi-node cluster).

## Deploy dev

The namespace is created separately. The Secret manifest intentionally contains no credentials; apply the overlay first, then populate the generated empty Secret before waiting for workloads to become ready.

```bash
kubectl create namespace discoeasm
kubectl apply -k overlays/dev
kubectl -n discoeasm create secret generic dev-backend-secret \\
  --from-literal=POSTGRES_USER=discoeasm \\
  --from-literal=POSTGRES_PASSWORD='<long-random-db-password>' \\
  --from-literal=DATABASE_URL='postgresql+psycopg://discoeasm:<long-random-db-password>@dev-db:5432/discoeasm' \\
  --from-literal=JWT_SECRET='<random-secret-at-least-32-characters>' \\
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n discoeasm rollout status statefulset/dev-postgres
kubectl -n discoeasm rollout status statefulset/dev-redis
kubectl -n discoeasm rollout status deployment/dev-backend
kubectl -n discoeasm rollout status deployment/dev-worker
kubectl -n discoeasm rollout status deployment/dev-frontend
kubectl -n discoeasm port-forward service/dev-frontend 8080:80
```

Open the frontend at `http://127.0.0.1:8080`. The frontend proxies API requests to the backend service. The dev overlay creates resources in namespace `discoeasm` with `dev-` name prefixes. The prod overlay expects a separate `prod-backend-secret` and a database URL using `prod-db`.

## Database and administrator bootstrap

After the backend is ready:

```bash
kubectl -n discoeasm exec deployment/dev-backend -- alembic upgrade head
kubectl -n discoeasm exec deployment/dev-backend -- env BOOTSTRAP_ADMIN_EMAIL=admin@example.com BOOTSTRAP_ADMIN_PASSWORD='<long-random-password>' python scripts/create_admin.py
```

Set `ALLOWED_SCAN_TARGETS` in the overlay ConfigMap to explicitly authorized hostnames/CIDRs. Private addresses remain blocked unless explicitly enabled for a controlled lab. Do not expose the scanner to the public internet without ingress authentication, TLS termination, NetworkPolicies, secrets management, backups, resource sizing and security review.

The dev/prod overlays are not yet a full operational platform: ingress/TLS certificates, network policies, external secret integration, backups, HA database/broker, autoscaling and observability must be designed for the target cluster.
