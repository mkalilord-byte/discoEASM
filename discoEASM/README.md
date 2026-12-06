# discoEASM

External Attack Surface Management (EASM) platform. The repository currently contains a legacy FastAPI/Jinja application (discoEASM/discoASM) and a newer API foundation (discoEASM/backend). New development targets the backend; the legacy application is retained for controlled migration and must not be assumed production-safe.

## Security-first development

- Active scans require an explicit target allowlist (ALLOWED_SCAN_TARGETS).
- Private and special-use IP ranges are denied by default.
- Scanner observations are evidence, not automatic proof of exploitability.
- The backend TLS module currently measures protocol negotiation only; it does not claim complete cipher enumeration, certificate trust validation, or CVE exploit tests.
- Never scan assets without explicit authorization.

See [SECURITY.md](SECURITY.md) for scope and finding-confidence rules and [backend/README.md](backend/README.md) for local development.
