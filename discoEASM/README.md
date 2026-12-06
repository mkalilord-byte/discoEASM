# discoEASM

External Attack Surface Management (EASM) platform. The repository currently contains a legacy FastAPI/Jinja application (discoEASM/discoASM) and a newer API foundation (discoEASM/backend). New development targets the backend; the legacy application is retained for controlled migration and must not be assumed production-safe.

## Security-first development

- Active scans require an explicit target allowlist (ALLOWED_SCAN_TARGETS).
- Private and special-use IP ranges are denied by default.
- Scanner observations are evidence, not automatic proof of exploitability.
- The backend TLS module currently measures protocol negotiation only; it does not claim complete cipher enumeration, certificate trust validation, or CVE exploit tests.
- Never scan assets without explicit authorization.

See [SECURITY.md](SECURITY.md) for scope and finding-confidence rules and [backend/README.md](backend/README.md) for local development.

## Local stack (development only)

From this directory, copy `backend/.env.example` to `backend/.env`. Replace `JWT_SECRET` with a unique random value and set `ALLOWED_SCAN_TARGETS` to the authorized test domains. The example database password matches the local-only Compose database. Start the services with `docker compose up --build`. Before using the API, apply migrations and bootstrap an administrator:

```bash
docker compose exec backend alembic upgrade head
docker compose exec -e BOOTSTRAP_ADMIN_EMAIL=admin@example.test -e BOOTSTRAP_ADMIN_PASSWORD='use-a-long-unique-password' backend python scripts/create_admin.py
```

Set `ALLOWED_SCAN_TARGETS` to the exact domains or CIDRs you are authorized to scan. An empty value intentionally disables active scans. These compose credentials are for isolated local development only and must never be reused in production.
