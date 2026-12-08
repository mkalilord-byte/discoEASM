# I'mPQCready — PQC Readiness Portal (standalone)

Servizio autonomo per l'assessment esterno TLS/PQC. Non avvia l'applicazione discoEASM completa e non richiede autenticazione, PostgreSQL, Redis o Celery.

## Build

Dal root del repository:

```bash
docker build -f discoEASM/pqc-portal/Dockerfile -t pqc-readiness-portal:local .
docker run --rm -p 8000:8000 pqc-readiness-portal:local
```

Aprire `http://localhost:8000/`. Health check: `/healthz`.

## Kubernetes

1. Sostituire `pqc.example.com` con il DNS reale nei due Ingress.
2. Creare il secret TLS `pqc-portal-tls` (o predisporre cert-manager).
3. Pubblicare l'immagine in GHCR con il tag `pqc-portal` oppure modificare l'immagine nel manifest.
4. Verificare che Traefik CRDs siano installate e che Cilium sia il CNI/policy engine attivo.
5. Applicare: `kubectl apply -k discoEASM/pqc-portal/k8s`.

Il namespace e il servizio sono indipendenti da PostgreSQL, Redis, Celery, JWT e dagli altri deployment discoEASM.

## Anti-abuso e confini di rete

### Limiti applicativi (standalone Docker)

Il portale standalone applica ulteriori limiti nel processo FastAPI:

- Massimo **5 scansioni attive** e **20 richieste in attesa**; attesa massima in coda **30 secondi**.
- Massimo **3 richieste di scansione al minuto per IP** e **20 all'ora per IP**.
- Massimo **10 esportazioni HTML/PDF al minuto per IP**.
- Le richieste oltre soglia ricevono HTTP 429 con header `Retry-After`.
- I contatori sono in memoria, non persistono IP o cronologia e vengono azzerati al riavvio.

Questi limiti applicativi sono **per processo**, non globali tra più worker o repliche. Il Dockerfile avvia Uvicorn con un solo worker: mantenere un solo worker e una sola replica finché non viene introdotto un rate limiter condiviso (Redis o WAF/API gateway). Non aumentare il numero di repliche per aumentare il throughput senza prima spostare contatori e coda su un servizio condiviso.

L'indirizzo usato per il rate limit è il peer TCP visto dall'applicazione. Non vengono accettati `X-Forwarded-For` o altri header controllabili dal client. In produzione, configurare il reverse proxy per validare e inoltrare l'IP client reale e configurare la fiducia nei proxy solo per gli indirizzi del proxy stesso; verificare che l'applicazione non sia raggiungibile aggirando il proxy.

### Protezioni per il deployment Kubernetes

- Il rate limit HTTP è applicato da Traefik alla sola API: 1 richiesta/s per IP, burst 2 e massimo 2 richieste simultanee. Le repliche applicative non mantengono contatori locali.
- Perché il contatore Traefik sia condiviso tra tutte le repliche applicative, mantenere il controller Traefik a **una replica**. Se si scala Traefik, spostare il rate limit su un WAF/API gateway con contatori condivisi prima di aumentare le repliche.
- Configurare Traefik per preservare l'IP client reale e fidarsi solo dei proxy/LB a monte. Non esporre direttamente il Service o la porta 8000.
- La CiliumNetworkPolicy consente DNS verso CoreDNS e TCP soltanto verso CIDR globali, escludendo reti private, loopback, link-local, metadata e range special-use; UDP applicativo è negato.
- Le sonde rifiutano risposte DNS che contengono indirizzi non globali e i redirect HTTP non vengono seguiti.
- Non usare la policy di rete come sostituto del controllo SSRF applicativo: entrambi i livelli sono richiesti.

### Configurazione per l'esposizione Internet

Prima del lancio, mettere il portale dietro Cloudflare o un WAF equivalente e configurare regole dedicate per `POST /api/public/pqc-readiness` e gli endpoint di export. Il rate limit applicativo è una seconda barriera, non una protezione DDoS: non sostituisce WAF, firewall ingress/egress, limiti del provider VPS e monitoraggio di CPU, memoria, durata delle scansioni, errori e risposte 429.

## Limiti tecnici del verdetto

READY richiede TLS 1.3, trust valido, negoziazione PQC osservata e certificato con chiave e firma PQC. NEAR richiede TLS 1.3 e trust valido più almeno un segnale PQC positivo. FAR indica che questi prerequisiti non sono dimostrati. La valutazione non certifica la PKI interna, gli HSM o i processi CA.

## Test

```bash
cd discoEASM/backend
PYTHONPATH=src pytest -q tests/test_public_pqc.py
```

La pipeline dedicata esegue test backend e build frontend/container.


## Readiness profiles and report exports

The scan response includes `readiness_profiles`:
- `external_endpoint`: the conservative legacy READY/NEAR/FAR endpoint verdict.
- `strict_full_pqc`: strict profile requiring TLS 1.3, valid trust, PQC KEX and signature capability, and PQC certificate signatures and public keys in the peer-presented chain.
- `dimensions`: separate evidence states for key exchange, signature capability, certificate signatures, certificate public keys, chain visibility and crypto agility. `inconclusive` and `not_assessed` are distinct from negative findings.

After a scan, the UI offers HTML and PDF exports. API:
- `POST /api/public/pqc-readiness/report/html`
- `POST /api/public/pqc-readiness/report/pdf`

Both accept `{"scan_result": <scan response>}`. The export is bounded to 512 KiB, HTML-escapes untrusted values and includes a SHA-256 digest of the submitted scan JSON. The digest is an integrity identifier, not a digital signature or server attestation: the report service receives the scan result from the browser and does not retain or independently re-run it. HTML is the full-detail report; PDF contains a formatted summary and bounded technical evidence.

## Real TLS interoperability lab

The dedicated CI job starts disposable TLS servers on loopback and sends the production scanner through its public API handler. Test-only DNS substitution maps the lab hostname to 127.0.0.1; no production allowlist or SSRF rule is relaxed and no external target is contacted.

The four endpoint profiles are:

| Lab endpoint | Certificate / PKI | TLS 1.3 key exchange | Expected external verdict |
| --- | --- | --- | --- |
| `classical` | RSA leaf + RSA CA | X25519 | FAR |
| `hybrid_classical_pki` | RSA leaf + RSA CA | X25519MLKEM768 | NEAR |
| `mixed_pqc_leaf_classical_ca` | ML-DSA-65 leaf key, classically signed by RSA CA | X25519MLKEM768 + ML-DSA-65 TLS signature | NEAR |
| `full_pqc` | Self-signed ML-DSA-65 certificate | X25519MLKEM768 + ML-DSA-65 TLS signature | READY |

The mixed-chain scenario is deliberately not READY: it proves that the leaf public key is PQC while the issuer signature and CA key remain classical. The scanner preserves this as `mixed_pq_and_classical_observed`, instead of collapsing it into either all-classical or fully-PQC.

Run the suite in an OpenSSL 3.5+ environment (ML-KEM TLS groups and ML-DSA are required):

```bash
cd discoEASM/backend
PYTHONPATH=src pytest -q tests/test_pqc_tls_lab.py
```

The CI job uses `python:3.12-slim-trixie`, checks that OpenSSL exposes `X25519MLKEM768` and `ML-DSA-65`, then runs all four end-to-end scenarios. Older local OpenSSL builds skip this interoperability suite; they do not count as a successful PQC lab run.


### Negative and boundary TLS scenarios

The same real-server lab also exercises certificate-validation failures and protocol boundaries through the public scan handler:

| Scenario | Real endpoint configuration | Expected evidence / verdict |
| --- | --- | --- |
| Expired certificate | RSA leaf signed by the trusted lab CA, validity ended before scan | Trust invalid; expired-certificate finding; FAR |
| Untrusted CA | Valid RSA leaf signed by a different CA absent from the scanner trust store | Chain-untrusted finding; FAR |
| Hostname mismatch | Trusted leaf whose SAN is `wrong-host.example`, scanned as `localhost` | Hostname-mismatch finding; FAR |
| Missing intermediate | Leaf signed by a trusted-root-issued intermediate, but server sends only the leaf | Chain validation fails; presented chain remains leaf-only; FAR |
| TLS 1.3, classical only | TLS 1.3 with X25519 and RSA authentication | TLS 1.3 confirmed, no hybrid KEX; FAR |
| ML-KEM without PQ authentication | TLS 1.3 with X25519MLKEM768 but RSA certificate/signature only | Hybrid KEX confirmed, PQ signature scheme absent; NEAR |
| TLS 1.2-only downgrade | Server permits TLS 1.2 only, even when its configured group list includes X25519MLKEM768 | TLS 1.2 observed, TLS 1.3 not negotiated, no PQ KEX evidence; FAR |

The negative-certificate tests use a test-only trust bundle via `SSL_CERT_FILE`. This does not alter production trust configuration. The missing-intermediate case deliberately does not serve the intermediate and asserts that the scanner does not retrieve AIA URLs or invent missing chain elements. The TLS 1.2-only case checks that advertising a TLS 1.3 hybrid group in configuration cannot make TLS 1.2 itself PQ-capable.

The scanner distinguishes a confirmed validation failure from an inconclusive handshake. The suite asserts concrete trust statuses and finding IDs rather than interpreting a generic connection failure as proof of a certificate defect.

## Scan-target privacy

The portal does not store or log the URL/hostname submitted for an assessment in its application statistics or scan database. The target is used transiently to perform the requested network checks and is returned to the requesting browser as part of that scan's result. The statistics store contains daily aggregate counters and duration totals only; it has no per-target or per-scan history.

This statement describes the portal application's own collection. Hosting, DNS, CDN, reverse-proxy and network providers may process connection metadata under their own operational logging and retention policies; review and configure those services before production launch. Do not enable request-body logging for the scan endpoint.


## Public methodology, privacy and security

The public portal includes dedicated Methodology, Privacy and Security & Responsible Disclosure sections. Their scope is intentionally limited to the standalone public scanner.

### Methodology

The scanner records externally observable evidence for TLS protocol negotiation, certificate trust/name validation, candidate TLS 1.3 key-exchange groups, candidate signature schemes, the peer-presented certificate chain and selected HTTP/TLS properties. Candidate key-exchange groups and signature schemes are offered in isolated handshakes. A successful handshake is positive evidence for that tested path; a failed candidate handshake is inconclusive and must not be interpreted as proof of server-side absence.

The legacy `external_endpoint` verdict is computed as follows:

- **READY:** TLS 1.3 and valid certificate trust, successful hybrid/PQC key-exchange evidence, successful PQ signature-scheme evidence, and PQC-positive certificate-signature and certificate-public-key evidence in the presented chain. Mixed PQ/classical chain dimensions count as partial positive evidence for this external verdict.
- **NEAR:** TLS 1.3 and valid trust, plus at least one positive PQC signal, but not all READY conditions.
- **FAR:** TLS 1.3/trust prerequisites or positive PQC signals are not demonstrated. FAR is an evidence verdict, not proof that the server has no PQC capability.

The separate `strict_full_pqc` profile is stricter: it requires the certificate signature and public-key dimensions to be wholly PQC-observed, not mixed. It also requires TLS 1.3, valid trust, PQC key exchange and PQ signature capability. A remote assessment cannot establish internal CA governance, HSM/key custody, issuance/revocation processes, full cryptographic inventory or organizational crypto agility.

Standards references: [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final), [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [NIST FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final), [TLS 1.3 — RFC 8446](https://www.rfc-editor.org/rfc/rfc8446).

### Privacy and data minimization

The application statistics database stores daily aggregate counters only: scan attempts, completed/failed outcomes, READY/NEAR/FAR totals and completed-scan duration aggregates. It does not create per-target or per-scan history. Aggregates are retained for 400 days; the public chart displays the last 30 days. Statistics are not backfilled.

The submitted target is processed transiently to resolve the hostname and perform the requested network checks; the scan response is returned to the requesting browser. The application statistics store does not persist the target hostname, URL or destination IP. Do not send credentials, tokens, personal data or sensitive query strings.

This application-level statement does not cover independent processing by hosting, DNS, CDN, reverse-proxy and network providers. Review their logging and retention settings before production. In particular, do not enable request-body logging for the scan endpoint, and minimize identifying data in operational logs.

### Security and responsible disclosure

- HTTPS-only targets; private, loopback, link-local, metadata and other special-use destinations are rejected by application scope validation.
- DNS answers are validated before connection, the scan does not follow redirects, and address/probe counts and scan concurrency are bounded.
- The production deployment requires both application SSRF checks and network egress filtering. In Kubernetes, apply and verify the supplied egress policy with a compatible policy engine (Cilium in the documented deployment); do not expose the scanner publicly until egress enforcement is active.
- Apply shared ingress rate limiting and in-flight request limits at the reverse proxy/WAF. Do not expose the application service port directly to the Internet.
- Scan only systems for which you have explicit authorization. This is an external TLS/PQC assessment tool, not a penetration-testing service.

For vulnerability reports, use [GitHub Security Advisories](https://github.com/mkalilord-byte/discoEASM/security/advisories/new) if private vulnerability reporting is enabled for the repository. Otherwise contact the project creator through [LinkedIn](https://www.linkedin.com/in/mauroscozzafava/) to arrange a private channel before sharing technical details. Do not publish exploit details or sensitive data in public issues. The project does not currently promise a bug bounty, response SLA or security certification.


## Knowledge Center and technical information

The public frontend includes a concise PQC Knowledge Center covering the post-quantum transition, ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), hybrid key exchange and migration planning. It also provides a Technical Information overview of the standalone architecture and public API.

### Standalone public API

- `POST /api/public/pqc-readiness` — accepts a JSON target and optional port, then performs an external HTTPS assessment.
- `GET /api/public/pqc-statistics` — exposes daily aggregate counters only.
- `POST /api/public/pqc-readiness/report/pdf` — creates a PDF report from the browser-submitted assessment result.
- `POST /api/public/pqc-readiness/report/html` — creates an HTML report from the browser-submitted assessment result.

The standalone portal uses a dedicated FastAPI application and SQLite aggregate statistics store; it does not require the main product's PostgreSQL, Redis, authentication or Celery services. The public frontend is a React/TypeScript application. The scanner separates DNS/scope validation, TLS and certificate inspection, TLS 1.2 cipher probing, HTTP header inspection, TLS 1.3 candidate negotiation and PQC readiness classification.

### Operational boundaries

The application enforces HTTPS-only target parsing, public-address validation, bounded DNS answers and scan concurrency, and does not follow redirects. These application checks must be complemented in production by reverse-proxy rate limiting and network egress filtering. The deployment must not be exposed publicly until egress filtering is verified. Candidate handshake failures are inconclusive and may reflect scanner runtime/provider capabilities, middleboxes or routing. The scanner inspects the certificate chain presented by the peer and does not retrieve missing intermediates through AIA.

The TLS interoperability lab uses local temporary OpenSSL servers and test certificates/trust stores. Its scenarios exercise classical, hybrid and PQC configurations and negative/boundary cases without probing Internet hosts.
