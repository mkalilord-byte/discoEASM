# PQC Readiness Portal (standalone)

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

- Il rate limit HTTP è applicato da Traefik alla sola API: 1 richiesta/s per IP, burst 2 e massimo 2 richieste simultanee. Le repliche applicative non mantengono contatori locali.
- Perché il contatore Traefik sia condiviso tra tutte le repliche applicative, mantenere il controller Traefik a **una replica**. Se si scala Traefik, spostare il rate limit su un WAF/API gateway con contatori condivisi (ad esempio una regola WAF Cloudflare) prima di aumentare le repliche.
- Configurare Traefik per preservare l'IP client reale e fidarsi solo dei proxy/LB a monte. Non esporre direttamente il Service o la porta 8000.
- La CiliumNetworkPolicy consente DNS verso CoreDNS e TCP soltanto verso CIDR globali, escludendo reti private, loopback, link-local, metadata e range special-use; UDP applicativo è negato.
- Le sonde rifiutano risposte DNS che contengono indirizzi non globali e i redirect HTTP non vengono seguiti.
- Non usare questa policy come sostituto del controllo SSRF applicativo: entrambi i livelli sono richiesti.
- Monitorare CPU, memoria, durata delle scansioni, errori e 429. Impostare limiti anche sul WAF e sul load balancer.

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
