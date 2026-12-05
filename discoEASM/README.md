# discoEASM

Progetto discoEASM.

## Struttura del progetto

```
discoEASM/
├── frontend/    # Applicazione frontend (UI)
├── backend/     # API backend (Python + FastAPI)
├── database/    # Script e risorse per il database (migrazioni, seed)
├── k8s/         # Manifest Kubernetes (Kustomize)
└── README.md
```

## Componenti

- **frontend/**: interfaccia utente dell'applicazione.
- **backend/**: API e logica applicativa in Python/FastAPI (healthcheck su `GET /health`).
- **database/**: migrazioni, seed e documentazione relativa allo schema dati.
- **k8s/**: manifest Kubernetes (base + overlay dev/prod) per il deploy.

## Avvio

Le istruzioni per ciascun componente sono nei rispettivi README:

- [frontend/README.md](frontend/README.md)
- [backend/README.md](backend/README.md)
- [database/README.md](database/README.md)
- [k8s/README.md](k8s/README.md)
