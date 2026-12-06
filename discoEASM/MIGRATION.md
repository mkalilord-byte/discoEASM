# Legacy migration plan

The legacy app under discoASM/ is retained for reference and must not be exposed as the new production service. Migration is by capability, not by copying implementation details.

| Legacy capability | New destination | Migration rule |
|---|---|---|
| Login/session | backend auth | Replace default credentials and session secret with hashed passwords and signed short-lived tokens. |
| Target CRUD | assets API + PostgreSQL | Enforce per-user ownership and explicit scan scope. |
| HTTP headers | scanning/http.py | Preserve response evidence; redirects are not followed and probes are bounded. |
| TLS protocols | scanning/tls.py | Record successful handshakes; do not infer named CVEs. |
| Cipher suite checks | scanning/ciphers.py | Report tested local OpenSSL candidates and incomplete coverage. |
| Certificate metadata | scanning/certificates.py | Parse peer certificate metadata; distinguish retrieval from trust validation. |
| Vulnerability tab | findings model | Findings require reproducible evidence, confidence and limitations. |
| Dashboard | frontend React app | Consume API responses; no server-side template coupling. |
| PDF export | future report service | Generate from persisted, versioned scan records only. |

Legacy TLS heuristic labels (POODLE, BEAST, LUCKY13, ROBOT, Logjam and downgrade) are not migrated as confirmed findings. Each requires a dedicated, validated test before it can be represented as confirmed. Existing legacy databases require a separate reviewed export/import procedure; no automatic destructive migration is provided.
