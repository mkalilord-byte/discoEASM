# discoASM

## Avvio locale

```bash
cd discoASM
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

App: `http://127.0.0.1:8000`  
Login default: `admin` / `admin123`

## Deploy su Kubernetes

```bash
cd discoASM
docker build -t discoasm:latest .
kubectl apply -f k8s/
kubectl get pods,svc
```

## Endpoint principali

- `GET /health`
- `GET/POST /login`, `GET/POST /logout`
- `GET/POST /api/targets`
- `PUT/DELETE /api/targets/{id}`
- `POST /api/scan/{target_id}`
- `GET /api/results`
- `GET /api/stats`
