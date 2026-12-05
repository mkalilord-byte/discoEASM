# Kubernetes

Manifest Kubernetes per discoEASM, gestiti con **Kustomize**.

## Struttura

```
k8s/
├── base/                  # Risorse base
│   ├── namespace.yaml
│   ├── backend-configmap.yaml
│   ├── backend-secret.yaml
│   ├── backend-deployment.yaml
│   ├── backend-service.yaml
│   └── kustomization.yaml
└── overlays/
    ├── dev/               # Overlay sviluppo
    └── prod/              # Overlay produzione
```

## Applicazione

```bash
# dev
kubectl apply -k k8s/overlays/dev

# prod
kubectl apply -k k8s/overlays/prod
```

## Note

- Il `Deployment` espone l'healthcheck su `GET /health` (porta 8000).
- `backend-secret.yaml` contiene valori di esempio: in ambienti reali usare Sealed Secrets / External Secrets o un secret manager.
- L'immagine `discoeasm-backend:latest` va sostituita con il riferimento al registry reale.
- Il DB (Postgres) non è incluso nei manifest base: va fornito come servizio gestito o aggiunto come risorsa dedicata.
