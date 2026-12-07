# Public PQC Readiness Portal

Una pagina pubblica, senza account, per misurare la postura TLS/PQC osservabile dall'esterno.

## API

`POST /api/public/pqc-readiness`

```json
{"target":"https://example.com","port":443}
```

La porta è opzionale; se omessa viene usata quella nell'URL oppure 443. Sono accettati solo endpoint HTTPS.

## Giudizio

- **READY**: TLS 1.3, certificato trusted e key exchange ibrido/PQC osservato, più chiave pubblica e firma PQC nella catena presentata.
- **NEAR**: TLS 1.3 e certificato trusted, con almeno un segnale positivo di capacità PQC.
- **FAR**: gli elementi precedenti non sono dimostrati.

Il verdetto è volutamente conservativo. Un endpoint TLS non consente di verificare la governance PKI interna, CA, HSM, issuance, revocation, inventario completo o piano di migrazione. Questi aspetti sono esplicitati come non verificabili, non dedotti.

## Sicurezza prima dell'esposizione pubblica

- Niente autenticazione richiesta all'utente, ma rate limiting e concorrenza sono obbligatori.
- Il codice rifiuta destinazioni non globali e risolve nuovamente/controlla gli indirizzi nei moduli di scansione.
- In produzione aggiungere egress firewall che blocchi reti private, loopback, link-local, metadata e destinazioni special-use; rate limiting condiviso (Redis/API gateway), timeout globali, audit e protezione anti-abuso.
- Non consentire scansioni UDP, port ranges, path HTTP o redirect.
- Le scansioni attive devono essere autorizzate dal proprietario dell'endpoint.

## Avvio

Il router va incluso nell'app FastAPI principale. La UI React del portale è in sviluppo.
