import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "./pqc.css";

type Language = "it" | "en";

const translations: Record<string, string> = {
  "Statistiche aggregate delle scansioni eseguite dal portale. Nessun dato relativo ai singoli target viene pubblicato.":"Aggregated scan statistics from the portal. No individual target data is published.",
  "Le statistiche non sono al momento disponibili. Riprova più tardi.":"Statistics are currently unavailable. Please try again later.",
  "Caricamento dei dati aggregati…":"Loading aggregated data…",
  "Scansioni avviate":"Scans started","Dal momento in cui la raccolta è stata attivata":"Since data collection was enabled",
  "Scansioni completate":"Completed scans","Tasso completamento:":"Completion rate:",
  "Tempo medio":"Average time","Solo scansioni completate":"Completed scans only",
  "Scansioni non completate":"Uncompleted scans","Errori dopo l'avvio della scansione":"Errors after scan start",
  "Distribuzione dei verdict":"Verdict distribution","I conteggi includono esclusivamente assessment completati.":"Counts include completed assessments only.",
  "Scansioni completate · ultimi 30 giorni":"Completed scans · last 30 days","Nessun dato giornaliero disponibile.":"No daily data available.",
  "Ogni barra rappresenta un giorno UTC; i giorni senza scansioni non vengono memorizzati.":"Each bar represents a UTC day; days with no scans are not stored.",
  "Periodo: dall'attivazione della raccolta · Conservazione:":"Period: since collection began · Retention:",
  "Ultimo aggiornamento:":"Last updated:","Nessun dato ancora raccolto":"No data collected yet",
  "Privacy by design: nessun hostname o IP salvato, nessuna cronologia individuale, nessun cookie analytics. Le statistiche vengono aggiornate automaticamente ogni 5 minuti.":"Privacy by design: no hostnames or IP addresses are stored, no individual scan history, and no analytics cookies. Statistics refresh automatically every 5 minutes.",
  "PQC READINESS PORTAL":"PQC READINESS PORTAL","PUBLIC ASSESSMENT":"PUBLIC ASSESSMENT",
  "Il futuro è post-quantum. Tu sei pronto?":"The future is post-quantum. Are you ready?",
  "Analisi esterna di TLS, certificati e capacità post-quantum. Nessun account richiesto.":"External assessment of TLS, certificates and post-quantum capabilities. No account required.",
  "Hostname o URL HTTPS":"HTTPS hostname or URL","Porta opzionale · Solo HTTPS · Destinazioni pubbliche":"Optional port · HTTPS only · Public destinations",
  "La tua privacy è una priorità.":"Your privacy comes first.",
  "TLS 1.3 non è stato osservato.":"TLS 1.3 was not observed.",
  "La catena TLS non è stata validata come trusted.":"The TLS certificate chain was not validated as trusted.",
  "Nessun key exchange ibrido/PQC è stato negoziato con successo.":"No hybrid/PQC key exchange was successfully negotiated.",
  "Nessuno schema di firma PQC è stato negoziato con successo.":"No PQC signature scheme was successfully negotiated.",
  "La catena presentata non dimostra una firma del certificato PQC.":"The presented chain does not demonstrate a PQC certificate signature.",
  "La catena presentata non dimostra una chiave pubblica PQC.":"The presented chain does not demonstrate a PQC public key.",
  "TLS 1.3, trust e key exchange ibrido/PQC sono confermati; la catena presentata mostra firme e chiavi PQC.":"TLS 1.3, trust and hybrid/PQC key exchange are confirmed; the presented chain shows PQC signatures and keys.",
  "Non memorizziamo gli URL o gli hostname nei database e nelle statistiche dell'applicazione.":"We do not store URLs or hostnames in application databases or statistics.",
  "Il target viene elaborato temporaneamente per eseguire l'analisi; conserviamo soltanto statistiche aggregate, senza riferimenti ai sistemi analizzati.":"The target is processed temporarily to perform the assessment; we retain only aggregated statistics, with no references to the systems assessed.",
  "I provider infrastrutturali possono trattare metadati di connessione secondo le proprie policy: consulta la nostra":"Infrastructure providers may process connection metadata under their own policies: see our",
  "Verifica protocolli, certificato e negoziazione PQC…":"Checking protocols, certificate and PQC negotiation…",
  "Scansione non riuscita":"Scan failed","Errore durante la scansione":"Error during scan",
  "VALUTAZIONE COMPLESSIVA":"OVERALL ASSESSMENT","Appena completata":"Just completed",
  "Segnali PQC completi osservati sull'endpoint.":"Full PQC signals observed on the endpoint.",
  "Sono presenti alcuni prerequisiti e segnali PQC, ma restano lacune.":"Some PQC prerequisites and signals are present, but gaps remain.",
  "L'endpoint non dimostra ancora una postura PQC sufficientemente avanzata.":"The endpoint does not yet demonstrate a sufficiently advanced PQC posture.",
  "Indicatori principali":"Key indicators","Rilevato":"Detected","Non rilevato":"Not detected","Validità certificato":"Certificate validity",
  "Non verificata":"Not verified","Supportato":"Supported","Non osservato":"Not observed","Non verificati":"Not verified",
  "Firma certificato PQC":"PQC certificate signature","Public key certificato PQC":"PQC certificate public key","Indicatori PKI pubblica":"Public PKI indicators",
  "Esporta assessment":"Export assessment","Report compatto oppure con evidenze tecniche complete.":"Compact report or report with full technical evidence.",
  "Full technical evidence":"Full technical evidence","Includi inventario e dati tecnici completi":"Include full inventory and technical data",
  "GENERAZIONE PDF…":"GENERATING PDF…","GENERAZIONE HTML…":"GENERATING HTML…","Esportazione non riuscita":"Export failed","Errore durante l'esportazione":"Error during export",
  "Profili di readiness":"Readiness profiles","Readiness per dimensione":"Readiness by dimension",
  "Dettagli tecnici":"Technical details","TLS e certificato":"TLS and certificate","Key exchange PQC / TLS 1.3":"PQC key exchange / TLS 1.3",
  "Scanner runtime e capacità locali":"Scanner runtime and local capabilities","Cipher suite e TLS 1.2":"Cipher suites and TLS 1.2",
  "Inventario certificati PQC":"PQC certificate inventory","Cryptographic inventory normalizzato":"Normalized cryptographic inventory",
  "Finding e raccomandazioni":"Findings and recommendations","Limiti della valutazione":"Assessment limitations","Report tecnico completo (JSON)":"Full technical report (JSON)",
  "PQC Knowledge Center":"PQC Knowledge Center",
  "Una guida pratica per capire perché la crittografia post-quantistica è importante, quali standard stanno emergendo e cosa può (e non può) dirci un test TLS.":"A practical guide to why post-quantum cryptography matters, which standards are emerging, and what a TLS test can—and cannot—tell us.",
  "Cos'è la Post-Quantum Cryptography?":"What is Post-Quantum Cryptography?",
  "La PQC comprende algoritmi progettati per resistere anche ad attacchi condotti con computer quantistici sufficientemente potenti. La transizione riguarda protocolli, certificati, applicazioni, dispositivi e processi di gestione delle chiavi: non basta aggiornare un singolo server.":"PQC includes algorithms designed to withstand attacks from sufficiently powerful quantum computers. The transition affects protocols, certificates, applications, devices and key-management processes: upgrading a single server is not enough.",
  "Da ricordare:":"Remember:","la minaccia quantistica non rende vulnerabile oggi ogni sistema, ma richiede pianificazione anticipata, soprattutto per dati che devono restare riservati a lungo.":"The quantum threat does not make every system vulnerable today, but it does require early planning—especially for data that must remain confidential for a long time.",
  "ML-KEM: stabilire un segreto condiviso":"ML-KEM: establishing a shared secret",
  "ML-KEM, standardizzato da NIST in FIPS 203 e derivato da CRYSTALS-Kyber, è un meccanismo di incapsulamento delle chiavi. Consente a due parti di ottenere un segreto condiviso su un canale pubblico. Non è una firma digitale e non sostituisce da solo certificati o autenticazione.":"ML-KEM, standardized by NIST in FIPS 203 and derived from CRYSTALS-Kyber, is a key-encapsulation mechanism. It allows two parties to establish a shared secret over a public channel. It is not a digital signature and does not, by itself, replace certificates or authentication.",
  "Nel portale:":"In this portal:","cerchiamo evidenza di gruppi di key exchange TLS ibridi/PQC supportati dal runtime di test.":"we look for evidence of hybrid/PQC TLS key-exchange groups supported by the test runtime.",
  "ML-DSA e firme digitali":"ML-DSA and digital signatures",
  "ML-DSA, standardizzato in NIST FIPS 204 e derivato da CRYSTALS-Dilithium, è uno schema di firma digitale post-quantistico. Le firme servono a verificare autenticità e integrità; sono una funzione diversa dal key establishment.":"ML-DSA, standardized in NIST FIPS 204 and derived from CRYSTALS-Dilithium, is a post-quantum digital signature scheme. Signatures verify authenticity and integrity; this is a different function from key establishment.",
  "valutiamo separatamente gli schemi di firma negoziabili nel TLS handshake e gli algoritmi osservabili nei certificati presentati.":"we assess signature schemes negotiable in the TLS handshake separately from algorithms visible in the presented certificates.",
  "SLH-DSA e firme hash-based":"SLH-DSA and hash-based signatures",
  "SLH-DSA, definito in NIST FIPS 205 e derivato da SPHINCS+, è una famiglia di firme digitali basate su hash. Offre un diverso insieme di compromessi rispetto a ML-DSA, inclusi dimensioni delle firme e prestazioni.":"SLH-DSA, defined in NIST FIPS 205 and derived from SPHINCS+, is a family of hash-based digital signatures. It offers a different set of trade-offs from ML-DSA, including signature size and performance.",
  "il supporto di uno standard non implica che sia già abilitato in ogni stack TLS o PKI.":"support for a standard does not mean it is already enabled in every TLS stack or PKI.",
  "Perché usare un key exchange ibrido?":"Why use a hybrid key exchange?",
  "Un approccio ibrido combina un meccanismo classico e uno post-quantistico nella derivazione del segreto. L'obiettivo è mantenere protezione anche se una delle componenti dovesse rivelarsi inadeguata, secondo la costruzione e il protocollo adottati.":"A hybrid approach combines a classical and a post-quantum mechanism when deriving the secret. The goal is to preserve protection even if one component proves inadequate, depending on the construction and protocol used.",
  "un key exchange ibrido non rende automaticamente post-quantistici il certificato, la firma TLS o l'intera PKI.":"a hybrid key exchange does not automatically make the certificate, TLS signature or entire PKI post-quantum.",
  "Da dove iniziare la migrazione?":"Where should migration begin?",
  "Costruisci un inventario crittografico, individua i sistemi con lunga durata dei dati e le dipendenze esterne, valuta supporto e vincoli di interoperabilità, pianifica prove controllate e definisci un percorso di aggiornamento e rollback.":"Build a cryptographic inventory, identify systems protecting long-lived data and external dependencies, assess support and interoperability constraints, plan controlled tests, and define an upgrade and rollback path.",
  "Priorità:":"Priority:","conoscere dove e perché usi la crittografia prima di scegliere algoritmi o date di sostituzione.":"understand where and why you use cryptography before choosing algorithms or replacement dates.",
  "Un punto essenziale:":"One key point:","TLS 1.3 non significa automaticamente PQC-ready. Versione del protocollo, key exchange, firma del handshake e algoritmi dei certificati sono dimensioni distinte e vanno valutate separatamente.":"TLS 1.3 does not automatically mean PQC-ready. Protocol version, key exchange, handshake signature and certificate algorithms are distinct dimensions and must be assessed separately.",
  "Standard ufficiali:":"Official standards:",
  "Technical Information":"Technical Information",
  "I'mPQCready è un portale pubblico autonomo per l'assessment TLS/PQC. Questa panoramica descrive i componenti e le interfacce della versione corrente, con una panoramica dei componenti e delle interfacce pubbliche.":"I'mPQCready is an independent public portal for TLS/PQC assessment. This overview describes the components and interfaces of the current version.",
  "Interfaccia React/TypeScript per invio del target, visualizzazione dei verdict e delle evidenze, consultazione dei profili e generazione dei report. Non richiede un account.":"React/TypeScript interface for submitting targets, viewing verdicts and evidence, reviewing profiles and generating reports. No account is required.",
  "Servizio FastAPI dedicato al portale pubblico. Il deployment standalone è separato dai servizi autenticati e dalle dipendenze PostgreSQL/Redis/Celery del prodotto principale.":"FastAPI service dedicated to the public portal. The standalone deployment is separate from authenticated services and the main product's PostgreSQL/Redis/Celery dependencies.",
  "Moduli Python separati per validazione del target e DNS, TLS/certificati, cipher TLS 1.2, HTTP headers, handshake TLS 1.3 e classificazione PQC.":"Separate Python modules handle target and DNS validation, TLS/certificates, TLS 1.2 ciphers, HTTP headers, TLS 1.3 handshakes and PQC classification.",
  "Archivio SQLite dedicato con soli contatori giornalieri e durate aggregate. Il volume persistente è necessario per conservare i dati tra sostituzioni del container.":"Dedicated SQLite store containing only daily counters and aggregated durations. Persistent storage preserves data when the container is replaced.",
  "API pubbliche":"Public APIs","Avvia un assessment. Body JSON:":"Starts an assessment. JSON body:",
  "; la porta è opzionale. Accetta solo HTTPS e destinazioni pubbliche; non seguire redirect né inserire credenziali, path o query string.":"; the port is optional. HTTPS and public destinations only; redirects are not followed. Do not include credentials, paths or query strings.",
  "Restituisce statistiche aggregate giornaliere e totali. Non espone target, IP o cronologia individuale.":"Returns daily and total aggregated statistics. It does not expose targets, IP addresses or individual scan history.",
  "Genera un report PDF a partire dal risultato dell'assessment fornito dal browser.":"Generates a PDF report from the assessment result supplied by the browser.",
  "Genera un report HTML a partire dal risultato dell'assessment fornito dal browser.":"Generates an HTML report from the assessment result supplied by the browser.",
  "Controlli e limiti tecnici":"Technical controls and limitations",
  "Solo HTTPS; validazione rigorosa di hostname/porta, risoluzione DNS e rifiuto di indirizzi privati, loopback, link-local, metadata e altri range special-use.":"HTTPS only; strict hostname/port validation, DNS resolution, and rejection of private, loopback, link-local, metadata and other special-use address ranges.",
  "Limiti sul numero di indirizzi DNS e scansioni simultanee; i redirect non vengono seguiti.":"Limits apply to the number of DNS addresses and concurrent scans; redirects are not followed.",
  "Rate limiting e limiti alle richieste concorrenti devono essere applicati dal reverse proxy. Il firewall egress deve essere attivo nell'ambiente di produzione; i controlli applicativi da soli non sostituiscono una policy di rete.":"Rate limiting and concurrent-request limits must be enforced by the reverse proxy. Egress firewall rules must be enabled in production; application controls alone do not replace network policy.",
  "Le prove TLS dipendono dalla versione e dalle capacità del runtime OpenSSL/provider. Un handshake candidato non riuscito è inconcludente, non prova l'assenza del supporto.":"TLS tests depend on the OpenSSL/provider runtime version and capabilities. A failed candidate handshake is inconclusive and does not prove that support is absent.",
  "La catena dei certificati valutata è quella presentata dal peer; il portale non ricostruisce intermedi mancanti tramite AIA.":"The evaluated certificate chain is the one presented by the peer; the portal does not retrieve missing intermediates via AIA.",
  "La scansione è un test remoto puntuale: load balancer e configurazioni multi-backend possono produrre risultati differenti tra connessioni.":"A scan is a point-in-time remote test: load balancers and multi-backend configurations may produce different results across connections.",
  "Test e verificabilità":"Testing and verifiability",
  "Il repository include test automatici backend/frontend e un laboratorio TLS locale basato su server temporanei OpenSSL, certificati di test e trust store dedicato. Gli scenari coprono configurazioni classiche, ibride e PQC, oltre a casi di confine come certificati scaduti, CA non attendibili, hostname errato, intermedi mancanti e TLS 1.2-only. I test del laboratorio non richiedono scansioni di host Internet.":"The repository includes automated backend/frontend tests and a local TLS lab based on temporary OpenSSL servers, test certificates and a dedicated trust store. Scenarios cover classical, hybrid and PQC configurations, as well as edge cases such as expired certificates, untrusted CAs, incorrect hostnames, missing intermediate certificates and TLS 1.2-only configurations. The lab tests do not require scans of Internet hosts.",
  "ASSESSMENT TRANSPARENCY":"ASSESSMENT TRANSPARENCY",
  "I'mPQCready esegue un assessment tecnico esterno dell'endpoint HTTPS indicato. Il risultato descrive le evidenze osservabili durante i test, nel momento in cui vengono eseguiti: non è una certificazione e non rappresenta un audit completo dell'organizzazione.":"I'mPQCready performs an external technical assessment of the specified HTTPS endpoint. Results describe evidence observable during testing at the time it is performed; this is not a certification or a full organizational audit.",
  "1 · TLS e trust":"1 · TLS and trust",
  "Verifichiamo la raggiungibilità HTTPS, i protocolli TLS negoziabili, la validità della catena presentata, la corrispondenza del nome host e alcuni parametri TLS/HTTP osservabili dall'esterno.":"We check HTTPS reachability, negotiable TLS protocols, the validity of the presented chain, hostname matching and selected TLS/HTTP parameters observable externally.",
  "2 · Key exchange":"2 · Key exchange",
  "Proviamo gruppi TLS 1.3 candidati, offrendo ciascun gruppo in handshake isolati. Un handshake ibrido completato è evidenza positiva di compatibilità per quel test, non una garanzia per ogni client o percorso produttivo.":"We test candidate TLS 1.3 groups, offering each group in an isolated handshake. A completed hybrid handshake is positive evidence of compatibility for that test, not a guarantee for every client or production path.",
  "3 · Firma TLS":"3 · TLS signatures",
  "Verifichiamo la compatibilità con gli schemi di firma PQC candidati tramite handshake separati. La capacità osservata non dimostra che ogni client o ogni connessione di produzione selezioni sempre quello schema.":"We test compatibility with candidate PQC signature schemes through separate handshakes. Observed capability does not mean every client or production connection will always select that scheme.",
  "4 · Certificati e PKI visibile":"4 · Certificates and visible PKI",
  "Classifichiamo gli algoritmi di chiave pubblica e le firme dei certificati che il server presenta. La catena osservata può essere incompleta e non equivale a un inventario di tutte le CA o dei certificati dell'organizzazione.":"We classify the public-key algorithms and certificate signatures presented by the server. The observed chain may be incomplete and is not an inventory of all the organization's CAs or certificates.",
  "Come interpretare i verdict":"How to interpret verdicts",
  "TLS 1.3 e trust validi, key exchange ibrido/PQC e schema di firma PQC negoziati con successo, più evidenza di chiave pubblica e firma PQC nella catena presentata. Per il profilo più rigoroso, consultare anche":"TLS 1.3 and valid trust, successful negotiation of hybrid/PQC key exchange and a PQC signature scheme, plus evidence of a PQC public key and signature in the presented chain. For the strictest profile, also see",
  "TLS 1.3 e trust validi, con almeno un segnale PQC positivo, ma senza tutte le evidenze richieste per READY. La catena può contenere elementi classici e PQC.":"TLS 1.3 and valid trust, with at least one positive PQC signal, but without all the evidence required for READY. The chain may contain both classical and PQC elements.",
  "I prerequisiti fondamentali o i segnali PQC richiesti non sono stati dimostrati. FAR descrive l'evidenza raccolta, non prova automaticamente che il sistema non supporti alcuna funzionalità PQC.":"The required baseline conditions or PQC signals were not demonstrated. FAR describes the evidence collected; it does not automatically prove that the system supports no PQC capabilities.",
  "Attenzione ai risultati inconcludenti.":"Beware of inconclusive results.",
  "Un handshake candidato fallito non prova l'assenza del supporto: può dipendere dalla versione/provider OpenSSL dello scanner, da middlebox, routing o comportamento di rete. Le dimensioni inconcludenti, non osservate e non valutate non sono intercambiabili.":"A failed candidate handshake does not prove that support is absent: it may depend on the scanner's OpenSSL/provider version, middleboxes, routing or network behavior. Inconclusive, not observed and not assessed dimensions are not interchangeable.",
  "non sono intercambiabili.":"are not interchangeable.",
  "Due prospettive complementari":"Two complementary perspectives",
  "riporta il verdict complessivo conservativo dell'endpoint.":"reports the endpoint's conservative overall verdict.",
  "applica un requisito più severo: oltre a TLS 1.3, trust, key exchange e firma PQC, richiede che le firme e le chiavi pubbliche classificate nella catena presentata siano PQC senza elementi classici o sconosciuti. Un endpoint può quindi avere un verdict esterno READY e non soddisfare il profilo strict se la catena è mista.":"applies a stricter requirement: in addition to TLS 1.3, trust, key exchange and PQC signatures, it requires the signatures and public keys classified in the presented chain to be PQC, with no classical or unknown elements. An endpoint may therefore receive an external READY verdict and still fail the strict profile if its chain is mixed.",
  "Limiti dell'assessment":"Assessment limitations",
  "È un test remoto e puntuale: un bilanciatore può instradare connessioni successive verso backend differenti.":"This is a point-in-time remote test: a load balancer may route successive connections to different backends.",
  "Non verifica CA interne, HSM, generazione e custodia delle chiavi, processi di emissione/revoca, firmware, codice applicativo o dati cifrati a riposo.":"It does not inspect internal CAs, HSMs, key generation and custody, issuance/revocation processes, firmware, application code or data encrypted at rest.",
  "Non valuta l'intero inventario crittografico né la crypto-agility organizzativa o il piano di migrazione.":"It does not assess the full cryptographic inventory, organizational crypto-agility or migration plan.",
  "La visibilità della catena dipende dai certificati effettivamente presentati dal peer; certificati intermedi o radice non inviati non vengono presunti.":"Chain visibility depends on the certificates actually presented by the peer; missing intermediates or root certificates are not assumed.",
  "Le capacità dipendono anche dal runtime crittografico dello scanner. Le primitive e gli standard PQC considerati includono ML-KEM (FIPS 203), ML-DSA (FIPS 204) e SLH-DSA (FIPS 205).":"Capabilities also depend on the scanner's cryptographic runtime. The PQC primitives and standards considered include ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205).",
  "DATA MINIMIZATION":"DATA MINIMIZATION","Privacy Policy":"Privacy Policy",
  "Il portale è progettato per eseguire verifiche senza creare una cronologia pubblica o applicativa dei target scansionati. Questa pagina descrive il trattamento effettuato dall'applicazione; i servizi infrastrutturali esterni hanno proprie politiche e responsabilità.":"The portal is designed to perform assessments without creating a public or application-level history of scanned targets. This page describes processing performed by the application; external infrastructure services have their own policies and responsibilities.",
  "Target delle scansioni.":"Scan targets.","L'applicazione non salva hostname o URL nel database delle statistiche e non crea record individuali delle scansioni. Il target viene elaborato temporaneamente per risolvere il nome e stabilire le connessioni di test; i dettagli del risultato sono restituiti al browser che ha richiesto la scansione. Non inviare dati personali, credenziali o URL contenenti token.":"The application does not save hostnames or URLs in the statistics database and does not create individual scan records. The target is processed temporarily to resolve the name and establish test connections; result details are returned to the browser that requested the scan. Do not submit personal data, credentials or URLs containing tokens.",
  "Dati trattati":"Data processed","Target e dati tecnici di connessione:":"Targets and technical connection data:",
  "hostname, porta e indirizzi IP risolti sono necessari per eseguire la verifica e vengono usati transitoriamente dal processo di scansione. Non sono inseriti nelle statistiche aggregate.":"hostnames, ports and resolved IP addresses are required for the assessment and are used temporarily by the scanning process. They are not included in aggregated statistics.",
  "Statistiche aggregate:":"Aggregated statistics:",
  "Dati restituiti al browser:":"Data returned to the browser:",
  "il risultato contiene il target e le evidenze tecniche per consentire all'utente di consultare ed esportare il proprio report. Il browser gestisce localmente la visualizzazione e il download.":"the result contains the target and technical evidence so users can review and export their report. The browser handles display and download locally.",
  "Metadati infrastrutturali:":"Infrastructure metadata:",
  "provider di hosting, DNS, CDN, reverse proxy e rete possono trattare indirizzi IP client, timestamp e metadati di connessione secondo le proprie configurazioni e informative.":"hosting, DNS, CDN, reverse-proxy and network providers may process client IP addresses, timestamps and connection metadata according to their configurations and policies.",
  "Conservazione e analytics":"Retention and analytics",
  "Le statistiche aggregate giornaliere sono conservate per un massimo configurato di 400 giorni. La dashboard pubblica mostra gli ultimi 30 giorni. La raccolta inizia con l'attivazione della relativa versione del portale e non ricostruisce dati precedenti. Il portale non usa cookie di analytics e non misura visite o visitatori tramite questa funzione.":"Daily aggregated statistics are retained for a configured maximum of 400 days. The public dashboard shows the last 30 days. Collection begins when the relevant portal version is enabled and does not reconstruct historical data. The portal uses no analytics cookies and does not measure visits or visitors through this feature.",
  "Log e fornitori":"Logs and providers",
  "I log operativi sono destinati alla diagnosi e alla sicurezza del servizio. La configurazione di produzione deve evitare il logging dei body delle richieste di scansione e deve limitare i dati identificativi nei log. I provider esterni possono applicare log e retention indipendenti: consulta le loro informative e le impostazioni del servizio prima di utilizzare il portale in produzione.":"Operational logs support service diagnostics and security. Production configuration must avoid logging scan request bodies and minimize identifying data in logs. External providers may apply independent logging and retention: review their policies and service settings before using the portal in production.",
  "Uso responsabile":"Responsible use",
  "Scansiona soltanto sistemi per i quali hai autorizzazione. Non inserire credenziali, query string, token, dati personali o informazioni riservate. Non usare il portale per sottoporre a test sistemi di terzi senza consenso.":"Scan only systems you are authorized to test. Do not enter credentials, query strings, tokens, personal data or confidential information. Do not use the portal to test third-party systems without consent.",
  "Contatti e aggiornamenti":"Contact and updates",
  "Per domande sul progetto o richieste relative alla privacy, contatta il creatore tramite":"For project questions or privacy-related requests, contact the creator via",
  "Questa informativa dovrà essere aggiornata con i dati effettivi del titolare, i recapiti dedicati, i provider scelti, le basi giuridiche e gli eventuali trasferimenti prima del lancio pubblico. Non sostituisce una verifica legale GDPR.":"This notice must be updated with the controller's actual details, dedicated contact information, selected providers, legal bases and any transfers before public launch. It does not replace a GDPR legal review.",
  "Informativa del progetto · Ultimo aggiornamento: dicembre 2026":"Project notice · Last updated: December 2026",
  "SECURITY & RESPONSIBLE USE":"SECURITY & RESPONSIBLE USE","Security & Responsible Disclosure":"Security & Responsible Disclosure",
  "La sicurezza dello scanner e dei sistemi analizzati è una priorità. I'mPQCready è uno strumento di assessment TLS/PQC limitato e non un servizio di penetration testing.":"The security of the scanner and assessed systems is a priority. I'mPQCready is a limited TLS/PQC assessment tool, not a penetration-testing service.",
  "Destinazioni consentite":"Allowed destinations",
  "Sono accettati soltanto target HTTPS pubblicamente instradabili. Gli indirizzi privati, loopback, link-local, metadata e gli altri range special-use vengono rifiutati dai controlli applicativi.":"Only publicly routable HTTPS targets are accepted. Private, loopback, link-local, metadata and other special-use address ranges are rejected by application controls.",
  "Controlli SSRF":"SSRF protections",
  "Il nome viene risolto e verificato prima delle connessioni; le risposte DNS non pubbliche vengono rifiutate. I redirect non vengono seguiti e il numero di indirizzi e i test sono limitati.":"The hostname is resolved and validated before connections are made; non-public DNS responses are rejected. Redirects are not followed, and the number of addresses and tests is limited.",
  "Controlli anti-abuso":"Abuse prevention",
  "La distribuzione prevede rate limiting e limiti alle richieste simultanee a livello proxy, oltre a un limite di scansione concorrente nell'applicazione. Le policy di egress di rete devono essere attive in produzione.":"The deployment uses proxy-level rate limiting and concurrent-request limits, as well as an application-level concurrent scan limit. Network egress policies must be enabled in production.",
  "Le statistiche pubbliche sono aggregate. Non viene esposta una cronologia individuale delle scansioni né vengono pubblicati hostname, IP o dettagli dei target.":"Public statistics are aggregated. No individual scan history is exposed, and no hostnames, IP addresses or target details are published.",
  "Uso autorizzato":"Authorized use","Utilizza lo scanner esclusivamente su sistemi che possiedi o per i quali hai un'autorizzazione esplicita. Sei responsabile di verificare che la scansione sia consentita dalle policy del proprietario e dai requisiti applicabili. Non tentare di aggirare i limiti tecnici o usare il servizio per attività disruptive.":"Use the scanner only on systems you own or are explicitly authorized to test. You are responsible for ensuring that scanning is permitted by the owner's policies and applicable requirements. Do not bypass technical limits or use the service for disruptive activity.",
  "Segnalazione responsabile di vulnerabilità":"Responsible vulnerability disclosure",
  "Non accedere, modificare, cancellare o divulgare dati di altri utenti; interrompi il test non appena hai evidenza del problema.":"Do not access, modify, delete or disclose other users' data; stop testing as soon as you have evidence of the issue.",
  "Non pubblicare dettagli tecnici, exploit o dati sensibili in issue o discussioni pubbliche.":"Do not publish technical details, exploits or sensitive data in public issues or discussions.",
  "Per una segnalazione responsabile, contatta il creatore tramite":"For responsible disclosure, contact the creator via",
  "per concordare un canale riservato prima di condividere dettagli.":"to agree on a private channel before sharing details.",
  "Includi una descrizione riproducibile, impatto, versione/commit interessato e una prova minima non distruttiva. Evita di allegare dati personali o segreti.":"Include a reproducible description, impact, affected version/commit and minimal non-destructive proof. Avoid attaching personal data or secrets.",
  "Il progetto è indipendente e al momento non dichiara un programma bug bounty, un SLA di risposta o una certificazione di sicurezza. La ricezione di una segnalazione non implica un impegno di ricompensa o una tempistica specifica; l'obiettivo è valutarla e coordinare una correzione responsabile.":"The project is independent and currently does not offer a bug bounty program, response SLA or security certification. Receiving a report does not imply a reward or a specific timeline; the goal is to assess it and coordinate a responsible fix.",
  "Scansioni da eseguire solo su sistemi per cui si dispone di autorizzazione.":"Scan only systems you are authorized to test.",
  "COMMUNITY & TRANSPARENCY":"COMMUNITY & TRANSPARENCY",
  "I'mPQCready in numbers":"I'mPQCready in numbers",
  "Valutazione esterna, non certificazione della PKI aziendale. Non può attestare governance delle CA, HSM, processi di emissione/revoca, inventario interno o piano di migrazione. Un handshake ibrido non rende PQC una catena di certificati classica.":"External assessment, not a certification of the organization's PKI. It cannot attest to CA governance, HSMs, issuance/revocation processes, internal inventory or migration plans. A hybrid handshake does not make a classical certificate chain post-quantum.",
  "il portale conserva contatori giornalieri di scansioni avviate, completate e non completate, distribuzione READY/NEAR/FAR e totali/durata delle scansioni completate. Non includono hostname, URL, IP, user-agent o cronologia per singolo utente.":"the portal stores daily counts of started, completed and uncompleted scans, READY/NEAR/FAR distribution, and totals/durations for completed scans. They do not include hostnames, URLs, IP addresses, user agents or per-user history.",
  ". Questa informativa dovrà essere aggiornata con i dati effettivi del titolare, i recapiti dedicati, i provider scelti, le basi giuridiche e gli eventuali trasferimenti prima del lancio pubblico. Non sostituisce una verifica legale GDPR.":". This notice must be updated with the controller's actual details, dedicated contact information, selected providers, legal bases and any transfers before public launch. It does not replace a GDPR legal review.",
  "I'm the creator of I'mPQCready, an independent project focused on Post-Quantum Cryptography readiness.":"I'm the creator of I'mPQCready, an independent project focused on post-quantum cryptography readiness.",
  "I'm interested in cybersecurity, infrastructure security and the evolution of cryptography.":"I'm interested in cybersecurity, infrastructure security and the evolution of cryptography.",
  "I built this portal to make PQC readiness easier to understand through practical TLS and certificate assessments.":"I built this portal to make PQC readiness easier to understand through practical TLS and certificate assessments.",
  "My goal is to help make the transition to post-quantum security more visible and approachable.":"My goal is to make the transition to post-quantum security more visible and approachable.",
  "If I'mPQCready helps you, you can support its development with a coffee. Every contribution is appreciated.":"If I'mPQCready helps you, you can support its development with a coffee. Every contribution is appreciated.",
  "☕ Support on Ko-fi":"☕ Support on Ko-fi",
  "Help keep I'mPQCready independent and accessible.":"Help keep I'mPQCready independent and accessible.",
  "I'mPQCready is an independent project. Support from organizations can help cover hosting and infrastructure costs, keeping the portal available and accessible to everyone.":"I'mPQCready is an independent project. Support from organizations can help cover hosting and infrastructure costs, keeping the portal available and accessible to everyone.",
  "Organizations interested in infrastructure support, hosting credits or technical partnerships are welcome to get in touch. The project's assessment methodology, results and technical decisions remain independent of any sponsor.":"Organizations interested in infrastructure support, hosting credits or technical partnerships are welcome to get in touch. The project's assessment methodology, results and technical decisions remain independent of any sponsor.",
  "· Independent Post-Quantum Readiness Assessment · Scansioni da eseguire solo su sistemi per cui si dispone di autorizzazione.":"· Independent Post-Quantum Readiness Assessment · Scan only systems you are authorized to test.",
  "Home":"Home","Methodology":"Methodology","Knowledge":"Knowledge","Technical":"Technical","Privacy":"Privacy","Security":"Security","Statistics":"Statistics",
  "SCANSIONE…":"SCANNING…","ANALIZZA →":"ANALYZE →",
  "Connect on LinkedIn ↗":"Connect on LinkedIn ↗","Found this useful?":"Found this useful?"
};

const STATUS_LABELS: Record<string, { it: string; en: string }> = {
  not_observed: { it: "Non osservato", en: "Not observed" },
  not_assessed: { it: "Non valutato", en: "Not assessed" },
  inconclusive: { it: "Inconcludente", en: "Inconclusive" },
  observed: { it: "Osservato", en: "Observed" },
  supported: { it: "Supportato", en: "Supported" },
  not_supported: { it: "Non supportato", en: "Not supported" },
  not_verified: { it: "Non verificato", en: "Not verified" },
  not_validated: { it: "Non validato", en: "Not validated" },
  valid: { it: "Valido", en: "Valid" },
  invalid: { it: "Non valido", en: "Invalid" },
  trusted: { it: "Attendibile", en: "Trusted" },
  untrusted: { it: "Non attendibile", en: "Untrusted" },
  mixed_pq_and_classical_observed: { it: "Componenti PQC e classiche osservate", en: "PQC and classical components observed" },
  classical_signature_observed: { it: "Firma classica osservata", en: "Classical signature observed" },
  classical_public_key_observed: { it: "Chiave pubblica classica osservata", en: "Classical public key observed" },
  "public certificate evidence only": { it: "Solo evidenze del certificato pubblico", en: "Public certificate evidence only" },
  "certificate chain, hostname and trust-store validation only": { it: "Solo verifica della catena, dell'hostname e dell'archivio CA", en: "Certificate chain, hostname and trust-store validation only" },
};

const PROFILE_LABELS: Record<string, { it: string; en: string }> = {
  external_endpoint: { it: "Endpoint esterno", en: "External endpoint" },
  strict_full_pqc: { it: "PQC completo rigoroso", en: "Strict full PQC" },
  key_exchange: { it: "Scambio delle chiavi", en: "Key exchange" },
  certificate_signature: { it: "Firma del certificato", en: "Certificate signature" },
  certificate_public_key: { it: "Chiave pubblica del certificato", en: "Certificate public key" },
};

function displayLabel(value: string, language: Language): string {
  return PROFILE_LABELS[value]?.[language] ?? value.replace(/_/g, " ");
}

function displayStatus(value: unknown, language: Language): string {
  if (typeof value !== "string") return String(value ?? "—");
  const normalized = value.trim().toLowerCase();
  const known = STATUS_LABELS[normalized];
  if (known) return known[language];
  // Never expose internal snake_case identifiers in user-facing labels.
  return value.replace(/_/g, " ");
}

function localizeNode(node: React.ReactNode, language: Language): React.ReactNode {
  if (language === "it") return node;
  if (typeof node === "string") {
    const trimmed = node.trim();
    const translated = translations[trimmed];
    if (!translated) return node;
    return node.startsWith(" ") || node.endsWith(" ") ? translated : translated;
  }
  if (Array.isArray(node)) return node.map((child) => localizeNode(child, language));
  if (React.isValidElement(node)) {
    const props = node.props as { children?: React.ReactNode };
    return React.cloneElement(node, undefined, localizeNode(props.children, language));
  }
  return node;
}

type Result = {
  target: { host: string; port: number; scheme: string };
  verdict: "ready" | "near" | "far";
  verdict_reasons?: string[];
  summary: Record<string, unknown>;
  tls: Record<string, any>;
  cipher_enumeration: Record<string, any>;
  http: Record<string, any>;
  post_quantum: Record<string, any>;
  tls13_negotiation: Record<string, any>;
  findings: any[];
  limitations: string[];
  scanned_at?: string;
  readiness_profiles?: {
    profiles?: Record<string, { status: string; description: string }>;
    dimensions?: Record<string, { status: string; evidence: string[]; limitations?: string[] }>;
    cryptographic_inventory?: Record<string, unknown>;
  };
};


type PublicStatistics = {
  collection_status: string;
  period: string;
  totals: {
    attempts: number; completed: number; failed: number;
    ready: number; near: number; far: number;
    completion_rate_percent: number | null;
    average_scan_duration_ms: number | null;
  };
  daily: Array<{ day: string; completed: number; ready: number; near: number; far: number }>;
  updated_at: string | null;
  retention_days: number;
  privacy: { stores_target_or_ip: boolean; uses_analytics_cookies: boolean; individual_scan_history: boolean };
};

function PublicStatisticsSection({ language }: { language: Language }) {
  const [stats, setStats] = useState<PublicStatistics | null>(null);
  const [status, setStatus] = useState<"loading" | "ready" | "unavailable">("loading");

  useEffect(() => {
    let active = true;
    const load = async () => {
      try {
        const response = await fetch("/api/public/pqc-statistics", { headers: { Accept: "application/json" } });
        if (!response.ok) throw new Error("Statistics unavailable");
        const data = await response.json() as PublicStatistics;
        if (active) { setStats(data); setStatus("ready"); }
      } catch {
        if (active) setStatus("unavailable");
      }
    };
    void load();
    const refresh = window.setInterval(() => { void load(); }, 300000);
    return () => { active = false; window.clearInterval(refresh); };
  }, []);

  const number = (value: number | null | undefined) =>
    value == null ? "—" : new Intl.NumberFormat().format(value);
  const duration = (value: number | null) =>
    value == null ? "—" : value < 1000 ? `${value} ms` : `${(value / 1000).toFixed(1)} s`;
  const maxDaily = Math.max(1, ...(stats?.daily.map(item => item.completed) ?? []));
  const totals = stats?.totals;

  return localizeNode(<section className="public-statistics" id="statistics" aria-labelledby="statistics-title">
    <div className="statistics-heading">
      <div><div className="eyebrow">COMMUNITY & TRANSPARENCY</div><h2 id="statistics-title">I'mPQCready in numbers</h2>
        <p>Statistiche aggregate delle scansioni eseguite dal portale. Nessun dato relativo ai singoli target viene pubblicato.</p></div>
      <span className={status === "ready" ? "statistics-status" : "statistics-status muted"}>{status === "ready" ? "LIVE DATA" : status === "loading" ? "LOADING" : "TEMPORARILY UNAVAILABLE"}</span>
    </div>
    {status === "unavailable" && <p className="statistics-message" role="status">Le statistiche non sono al momento disponibili. Riprova più tardi.</p>}
    {status === "loading" && <p className="statistics-message" role="status">Caricamento dei dati aggregati…</p>}
    {status === "ready" && totals && <>
      <div className="statistics-grid">
        <article className="stat-card"><span>Scansioni avviate</span><strong>{number(totals.attempts)}</strong><small>Dal momento in cui la raccolta è stata attivata</small></article>
        <article className="stat-card"><span>Scansioni completate</span><strong>{number(totals.completed)}</strong><small>Tasso completamento: {totals.completion_rate_percent == null ? "—" : `${totals.completion_rate_percent}%`}</small></article>
        <article className="stat-card"><span>Tempo medio</span><strong>{duration(totals.average_scan_duration_ms)}</strong><small>Solo scansioni completate</small></article>
        <article className="stat-card"><span>Scansioni non completate</span><strong>{number(totals.failed)}</strong><small>Errori dopo l'avvio della scansione</small></article>
      </div>
      <div className="statistics-lower">
        <article className="statistics-panel"><h3>Distribuzione dei verdict</h3>
          <div className="verdict-stat"><span>READY</span><strong>{number(totals.ready)}</strong></div>
          <div className="verdict-stat"><span>NEAR</span><strong>{number(totals.near)}</strong></div>
          <div className="verdict-stat"><span>FAR</span><strong>{number(totals.far)}</strong></div>
          <small>I conteggi includono esclusivamente assessment completati.</small>
        </article>
        <article className="statistics-panel"><h3>Scansioni completate · ultimi 30 giorni</h3>
          {stats.daily.length === 0 ? <p className="statistics-empty">Nessun dato giornaliero disponibile.</p> :
            <div className="daily-bars" role="img" aria-label="Grafico giornaliero delle scansioni completate negli ultimi 30 giorni">
              {stats.daily.map(item => <div className="daily-bar-column" key={item.day} title={`${item.day}: ${item.completed} scansioni`}>
                <span style={{ height: `${Math.max(3, item.completed / maxDaily * 100)}%` }} />
              </div>)}
            </div>}
          <small>Ogni barra rappresenta un giorno UTC; i giorni senza scansioni non vengono memorizzati.</small>
        </article>
      </div>
      <div className="statistics-footnote">
        <span>Periodo: dall'attivazione della raccolta · Conservazione: {stats.retention_days} giorni</span>
        <span>Ultimo aggiornamento: {stats.updated_at ? new Date(stats.updated_at).toLocaleString() : "Nessun dato ancora raccolto"}</span>
      </div>
      <p className="statistics-privacy">Privacy by design: nessun hostname o IP salvato, nessuna cronologia individuale, nessun cookie analytics. Le statistiche vengono aggiornate automaticamente ogni 5 minuti.</p>
    </>}
  </section>, language);
}

export function PqcApp() {
  const page = new URLSearchParams(window.location.search).get("page");
  const [target, setTarget] = useState("");
  const [port, setPort] = useState("");
  const [result, setResult] = useState<Result | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [exporting, setExporting] = useState<"html" | "pdf" | null>(null);
  const [includeFullEvidence, setIncludeFullEvidence] = useState(false);
  const [language, setLanguage] = useState<Language>(() => {
    const saved = window.localStorage.getItem("impqcready-language");
    if (saved === "it" || saved === "en") return saved;
    return (navigator.language || "en").toLowerCase().startsWith("it") ? "it" : "en";
  });

  useEffect(() => { window.localStorage.setItem("impqcready-language", language); document.documentElement.lang = language; }, [language]);

  async function scan(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true); setError(""); setResult(null);
    try {
      const normalizedTarget = target.trim().replace(/^https:\/\//i, "").replace(/\/$/, "");
      const response = await fetch("/api/public/pqc-readiness", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: normalizedTarget, ...(port ? { port: Number(port) } : {}) })
      });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.detail || "Scansione non riuscita");
      setResult(payload);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Errore durante la scansione");
    } finally { setBusy(false); }
  }

  async function exportReport(format: "html" | "pdf") {
    if (!result) return;
    setExporting(format); setError("");
    try {
      const response = await fetch(`/api/public/pqc-readiness/report/${format}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scan_result: result, include_full_evidence: includeFullEvidence })
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "Esportazione non riuscita");
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `pqc-readiness-${result.target.host}.${format}`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Errore durante l'esportazione");
    } finally { setExporting(null); }
  }

  const pretty = (value: unknown) => JSON.stringify(value ?? {}, null, 2);
  const statusLabel = result?.verdict === "ready" ? "READY" : result?.verdict === "near" ? "NEAR" : "FAR";
  const checks = result ? [
    ["TLS 1.3", result.summary.tls13 ? "Rilevato" : "Non rilevato"],
    ["Validità certificato", displayStatus(result.summary.certificate_trust ?? "Non verificata", language)],
    ["PQC key exchange", result.summary.pqc_hybrid_key_exchange ? "Supportato" : "Non osservato"],
    ["PQC signature scheme", result.summary.pqc_signature_scheme_accepted ? "Supportato" : "Non osservato"],
    ["Firma certificato PQC", displayStatus(result.summary.pqc_certificate_signature ?? "Non verificata", language)],
    ["Public key certificato PQC", displayStatus(result.summary.pqc_certificate_public_key ?? "Non verificata", language)],
    ["Indicatori PKI pubblica", displayStatus(result.summary.pki_public_indicators ?? "Non verificati", language)]
  ] : [];

  return localizeNode(<main className="pqc-shell">
    <header className={`pqc-header${page ? " pqc-header--info" : ""}`}><a className="brand-lockup" href="/" aria-label="I'mPQCready home"><img src="/impqcready-mark.svg" alt="" /><span className="brand-name">I’m<span>PQC</span>ready</span></a><span className="brand-subtitle">PQC READINESS PORTAL</span><nav className="site-nav" aria-label="Navigazione principale"><a href="/">Home</a><a href="/?page=methodology">Methodology</a><a href="/?page=knowledge">Knowledge</a><a href="/?page=technical">Technical</a><a href="/?page=privacy">Privacy</a><a href="/?page=security">Security</a><a href="/?page=statistics">Statistics</a></nav><div className="language-switch" role="group" aria-label="Language"><button type="button" className={language === "it" ? "active" : ""} aria-pressed={language === "it"} onClick={() => setLanguage("it")}>IT</button><button type="button" className={language === "en" ? "active" : ""} aria-pressed={language === "en"} onClick={() => setLanguage("en")}>EN</button></div><span className="public-tag">PUBLIC ASSESSMENT</span></header>
{!page && <>
    <section className="hero">
      <div className="eyebrow">POST-QUANTUM CRYPTOGRAPHY</div>
      <h1>Il futuro è post-quantum. Tu sei pronto?</h1>
      <p>Analisi esterna di TLS, certificati e capacità post-quantum. Nessun account richiesto.</p>
      <form className="scan-form" onSubmit={scan}>
        <label htmlFor="target">Hostname o URL HTTPS</label>
        <div className="input-row">
          <input id="target" value={target} onChange={e=>setTarget(e.target.value)} placeholder="example.com" required disabled={busy}/>
          <input className="port-input" aria-label="Porta opzionale" value={port} onChange={e=>setPort(e.target.value.replace(/\D/g,"").slice(0,5))} placeholder="443" inputMode="numeric" disabled={busy}/>
          <button disabled={busy || !target.trim()}>{busy ? "SCANSIONE…" : "ANALIZZA →"}</button>
        </div>
        <small>Porta opzionale · Solo HTTPS · Destinazioni pubbliche</small>
      </form>
      <div className="scan-privacy-note" role="note">
        <span aria-hidden="true">⌑</span>
        {language === "it" ? <p><strong>La tua privacy è una priorità.</strong> Non memorizziamo gli URL o gli hostname nei database e nelle statistiche dell'applicazione. Il target viene elaborato temporaneamente per eseguire l'analisi; conserviamo soltanto statistiche aggregate, senza riferimenti ai sistemi analizzati. I provider infrastrutturali possono trattare metadati di connessione secondo le proprie policy: consulta la nostra <a href="#privacy">Privacy Policy</a>.</p> : <p><strong>Your privacy comes first.</strong> We do not store URLs or hostnames in application databases or statistics. The target is processed temporarily to perform the assessment; we retain only aggregated statistics, with no references to the systems assessed. Infrastructure providers may process connection metadata under their own policies: see our <a href="#privacy">Privacy Policy</a>.</p>}
      </div>
      {busy && <div className="progress"><span/> Verifica protocolli, certificato e negoziazione PQC…</div>}
      {error && <div className="error">{error}</div>}
    </section>
    {result && <section className="results">
      <div className="verdict-card">
        <div><div className="eyebrow">VALUTAZIONE COMPLESSIVA</div><h2>{statusLabel}</h2><p>{result.target.host}:{result.target.port} · {result.scanned_at ? new Date(result.scanned_at).toLocaleString() : "Appena completata"}</p></div>
        <div className="verdict-note">
          {result.verdict === "ready" ? "Segnali PQC completi osservati sull'endpoint." : result.verdict === "near" ? "Sono presenti alcuni prerequisiti e segnali PQC, ma restano lacune." : "L'endpoint non dimostra ancora una postura PQC sufficientemente avanzata."}
          {result.verdict_reasons?.length ? <ul className="verdict-reasons">{result.verdict_reasons.map((reason, index) => <li key={index}>{displayStatus(reason, language)}</li>)}</ul> : null}
        </div>
      </div>
      <h3>Indicatori principali</h3>
      <div className="check-grid">{checks.map(([name,value])=><article className="check" key={name}><span>{name}</span><strong>{value}</strong></article>)}</div>
      <div className="export-actions" aria-label="Esporta report">
        <div><strong>Esporta assessment</strong><small>Report compatto oppure con evidenze tecniche complete.</small></div>
        <label className="evidence-toggle"><input type="checkbox" checked={includeFullEvidence} onChange={e => setIncludeFullEvidence(e.target.checked)} /><span><strong>Full technical evidence</strong><small>Includi inventario e dati tecnici completi</small></span></label>
        <button type="button" onClick={() => exportReport("pdf")} disabled={exporting !== null}>{exporting === "pdf" ? "GENERAZIONE PDF…" : "↓ PDF"}</button>
        <button type="button" className="secondary" onClick={() => exportReport("html")} disabled={exporting !== null}>{exporting === "html" ? "GENERAZIONE HTML…" : "↓ HTML"}</button>
      </div>
      {result.readiness_profiles?.profiles && <><h3>Profili di readiness</h3>
        <div className="check-grid">{Object.entries(result.readiness_profiles.profiles).map(([name, item]) =>
          <article className="check" key={name}><span>{displayLabel(name, language)}</span><strong>{displayStatus(item.status, language)}</strong><small>{displayStatus(item.description, language)}</small></article>
        )}</div>
      </>}
      {result.readiness_profiles?.dimensions && <><h3>Readiness per dimensione</h3>
        <div className="check-grid">{Object.entries(result.readiness_profiles.dimensions).map(([name, item]) =>
          <article className="check" key={name}><span>{displayLabel(name, language)}</span><strong>{displayStatus(item.status, language)}</strong><small>{item.evidence.map((entry) => displayStatus(entry, language)).join(" · ")}</small></article>
        )}</div>
      </>}
      <h3>Dettagli tecnici</h3>
      <div className="detail-grid">
        <details open><summary>TLS e certificato</summary><pre>{pretty({protocols:result.tls.protocols, certificate:result.tls.certificate, trust:result.tls.certificate_trust})}</pre></details>
        <details><summary>Key exchange PQC / TLS 1.3</summary><pre>{pretty(result.tls13_negotiation.key_exchange)}</pre></details>
        <details><summary>TLS 1.3 cipher suite</summary><pre>{pretty(result.tls13_negotiation.cipher_suites)}</pre></details>
        <details><summary>Signature scheme</summary><pre>{pretty(result.tls13_negotiation.signature_schemes)}</pre></details>
        <details><summary>Scanner runtime e capacità locali</summary><pre>{pretty(result.tls13_negotiation.scanner_runtime)}</pre></details>
        <details><summary>Cipher suite e TLS 1.2</summary><pre>{pretty(result.cipher_enumeration)}</pre></details>
        <details><summary>HTTP security headers</summary><pre>{pretty(result.http)}</pre></details>
        <details><summary>Inventario certificati PQC</summary><pre>{pretty({signatures:result.post_quantum.certificate_signatures, public_keys:result.post_quantum.certificate_public_keys})}</pre></details>
        <details><summary>Cryptographic inventory normalizzato</summary><pre>{pretty(result.readiness_profiles?.cryptographic_inventory)}</pre></details>
        <details><summary>Finding e raccomandazioni</summary><pre>{pretty(result.findings)}</pre></details>
        <details><summary>Limiti della valutazione</summary><pre>{pretty(result.limitations)}</pre></details>
      </div>
      <details className="full-report"><summary>Report tecnico completo (JSON)</summary><pre>{pretty(result)}</pre></details>
      <p className="disclaimer">Valutazione esterna, non certificazione della PKI aziendale. Non può attestare governance delle CA, HSM, processi di emissione/revoca, inventario interno o piano di migrazione. Un handshake ibrido non rende PQC una catena di certificati classica.</p>
    </section>}
    

</>}

{page === "knowledge" && <>
    <section className="info-section" id="knowledge" aria-labelledby="knowledge-title">
      <div className="eyebrow">LEARN THE PQC TRANSITION</div>
      <h2 id="knowledge-title">PQC Knowledge Center</h2>
      <p className="info-lead">Una guida pratica per capire perché la crittografia post-quantistica è importante, quali standard stanno emergendo e cosa può (e non può) dirci un test TLS.</p>
      <div className="knowledge-grid">
        <article className="knowledge-card"><span className="knowledge-index">01 / THE BASICS</span><h3>Cos'è la Post-Quantum Cryptography?</h3><p>La PQC comprende algoritmi progettati per resistere anche ad attacchi condotti con computer quantistici sufficientemente potenti. La transizione riguarda protocolli, certificati, applicazioni, dispositivi e processi di gestione delle chiavi: non basta aggiornare un singolo server.</p><p><strong>Da ricordare:</strong> la minaccia quantistica non rende vulnerabile oggi ogni sistema, ma richiede pianificazione anticipata, soprattutto per dati che devono restare riservati a lungo.</p></article>
        <article className="knowledge-card"><span className="knowledge-index">02 / KEY ESTABLISHMENT</span><h3>ML-KEM: stabilire un segreto condiviso</h3><p>ML-KEM, standardizzato da NIST in FIPS 203 e derivato da CRYSTALS-Kyber, è un meccanismo di incapsulamento delle chiavi. Consente a due parti di ottenere un segreto condiviso su un canale pubblico. Non è una firma digitale e non sostituisce da solo certificati o autenticazione.</p><p><strong>Nel portale:</strong> cerchiamo evidenza di gruppi di key exchange TLS ibridi/PQC supportati dal runtime di test.</p></article>
        <article className="knowledge-card"><span className="knowledge-index">03 / DIGITAL SIGNATURES</span><h3>ML-DSA e firme digitali</h3><p>ML-DSA, standardizzato in NIST FIPS 204 e derivato da CRYSTALS-Dilithium, è uno schema di firma digitale post-quantistico. Le firme servono a verificare autenticità e integrità; sono una funzione diversa dal key establishment.</p><p><strong>Nel portale:</strong> valutiamo separatamente gli schemi di firma negoziabili nel TLS handshake e gli algoritmi osservabili nei certificati presentati.</p></article>
        <article className="knowledge-card"><span className="knowledge-index">04 / HASH-BASED SIGNATURES</span><h3>SLH-DSA e firme hash-based</h3><p>SLH-DSA, definito in NIST FIPS 205 e derivato da SPHINCS+, è una famiglia di firme digitali basate su hash. Offre un diverso insieme di compromessi rispetto a ML-DSA, inclusi dimensioni delle firme e prestazioni.</p><p><strong>Da ricordare:</strong> il supporto di uno standard non implica che sia già abilitato in ogni stack TLS o PKI.</p></article>
        <article className="knowledge-card"><span className="knowledge-index">05 / HYBRID CRYPTOGRAPHY</span><h3>Perché usare un key exchange ibrido?</h3><p>Un approccio ibrido combina un meccanismo classico e uno post-quantistico nella derivazione del segreto. L'obiettivo è mantenere protezione anche se una delle componenti dovesse rivelarsi inadeguata, secondo la costruzione e il protocollo adottati.</p><p><strong>Da ricordare:</strong> un key exchange ibrido non rende automaticamente post-quantistici il certificato, la firma TLS o l'intera PKI.</p></article>
        <article className="knowledge-card"><span className="knowledge-index">06 / MIGRATION</span><h3>Da dove iniziare la migrazione?</h3><p>Costruisci un inventario crittografico, individua i sistemi con lunga durata dei dati e le dipendenze esterne, valuta supporto e vincoli di interoperabilità, pianifica prove controllate e definisci un percorso di aggiornamento e rollback.</p><p><strong>Priorità:</strong> conoscere dove e perché usi la crittografia prima di scegliere algoritmi o date di sostituzione.</p></article>
      </div>
      <div className="info-callout"><strong>Un punto essenziale:</strong> TLS 1.3 non significa automaticamente PQC-ready. Versione del protocollo, key exchange, firma del handshake e algoritmi dei certificati sono dimensioni distinte e vanno valutate separatamente.</div>
      <p className="reference-links">Standard ufficiali: <a href="https://csrc.nist.gov/pubs/fips/203/final" target="_blank" rel="noopener noreferrer">FIPS 203 · ML-KEM</a> · <a href="https://csrc.nist.gov/pubs/fips/204/final" target="_blank" rel="noopener noreferrer">FIPS 204 · ML-DSA</a> · <a href="https://csrc.nist.gov/pubs/fips/205/final" target="_blank" rel="noopener noreferrer">FIPS 205 · SLH-DSA</a>.</p>
    </section>
</>}

{page === "technical" && <>
    <section className="info-section" id="technical" aria-labelledby="technical-title">
      <div className="eyebrow">UNDER THE HOOD</div>
      <h2 id="technical-title">Technical Information</h2>
      <p className="info-lead">I'mPQCready è un portale pubblico autonomo per l'assessment TLS/PQC. Questa panoramica descrive i componenti e le interfacce della versione corrente, con una panoramica dei componenti e delle interfacce pubbliche.</p>
      <div className="info-grid">
        <article className="info-card"><h3>Frontend</h3><p>Interfaccia React/TypeScript per invio del target, visualizzazione dei verdict e delle evidenze, consultazione dei profili e generazione dei report. Non richiede un account.</p></article>
        <article className="info-card"><h3>Standalone API</h3><p>Servizio FastAPI dedicato al portale pubblico. Il deployment standalone è separato dai servizi autenticati e dalle dipendenze PostgreSQL/Redis/Celery del prodotto principale.</p></article>
        <article className="info-card"><h3>Scanner engine</h3><p>Moduli Python separati per validazione del target e DNS, TLS/certificati, cipher TLS 1.2, HTTP headers, handshake TLS 1.3 e classificazione PQC.</p></article>
        <article className="info-card"><h3>Aggregate statistics</h3><p>Archivio SQLite dedicato con soli contatori giornalieri e durate aggregate. Il volume persistente è necessario per conservare i dati tra sostituzioni del container.</p></article>
      </div>
      <h3>API pubbliche</h3>
      <div className="technical-endpoints">
        <article><span className="method-post">POST</span><code>/api/public/pqc-readiness</code><p>Avvia un assessment. Body JSON: <code>{'{ "target": "example.com", "port": 443 }'}</code>; la porta è opzionale. Accetta solo HTTPS e destinazioni pubbliche; non seguire redirect né inserire credenziali, path o query string.</p></article>
        <article><span className="method-get">GET</span><code>/api/public/pqc-statistics</code><p>Restituisce statistiche aggregate giornaliere e totali. Non espone target, IP o cronologia individuale.</p></article>
        <article><span className="method-post">POST</span><code>/api/public/pqc-readiness/report/pdf</code><p>Genera un report PDF a partire dal risultato dell'assessment fornito dal browser.</p></article>
        <article><span className="method-post">POST</span><code>/api/public/pqc-readiness/report/html</code><p>Genera un report HTML a partire dal risultato dell'assessment fornito dal browser.</p></article>
      </div>
      <h3>Controlli e limiti tecnici</h3>
      <ul>
        <li>Solo HTTPS; validazione rigorosa di hostname/porta, risoluzione DNS e rifiuto di indirizzi privati, loopback, link-local, metadata e altri range special-use.</li>
        <li>Limiti sul numero di indirizzi DNS e scansioni simultanee; i redirect non vengono seguiti.</li>
        <li>Rate limiting e limiti alle richieste concorrenti devono essere applicati dal reverse proxy. Il firewall egress deve essere attivo nell'ambiente di produzione; i controlli applicativi da soli non sostituiscono una policy di rete.</li>
        <li>Le prove TLS dipendono dalla versione e dalle capacità del runtime OpenSSL/provider. Un handshake candidato non riuscito è inconcludente, non prova l'assenza del supporto.</li>
        <li>La catena dei certificati valutata è quella presentata dal peer; il portale non ricostruisce intermedi mancanti tramite AIA.</li>
        <li>La scansione è un test remoto puntuale: load balancer e configurazioni multi-backend possono produrre risultati differenti tra connessioni.</li>
      </ul>
      <h3>Test e verificabilità</h3>
      <p>Il repository include test automatici backend/frontend e un laboratorio TLS locale basato su server temporanei OpenSSL, certificati di test e trust store dedicato. Gli scenari coprono configurazioni classiche, ibride e PQC, oltre a casi di confine come certificati scaduti, CA non attendibili, hostname errato, intermedi mancanti e TLS 1.2-only. I test del laboratorio non richiedono scansioni di host Internet.</p>
      <p className="reference-links"><a href="https://www.rfc-editor.org/rfc/rfc8446" target="_blank" rel="noopener noreferrer">TLS 1.3 · RFC 8446</a>.</p>
    </section>
</>}

{page === "methodology" && <>
    <section className="info-section" id="methodology" aria-labelledby="methodology-title">
      <div className="eyebrow">ASSESSMENT TRANSPARENCY</div>
      <h2 id="methodology-title">Methodology</h2>
      <p className="info-lead">I'mPQCready esegue un assessment tecnico esterno dell'endpoint HTTPS indicato. Il risultato descrive le evidenze osservabili durante i test, nel momento in cui vengono eseguiti: non è una certificazione e non rappresenta un audit completo dell'organizzazione.</p>
      <div className="info-grid">
        <article className="info-card"><h3>1 · TLS e trust</h3><p>Verifichiamo la raggiungibilità HTTPS, i protocolli TLS negoziabili, la validità della catena presentata, la corrispondenza del nome host e alcuni parametri TLS/HTTP osservabili dall'esterno.</p></article>
        <article className="info-card"><h3>2 · Key exchange</h3><p>Proviamo gruppi TLS 1.3 candidati, offrendo ciascun gruppo in handshake isolati. Un handshake ibrido completato è evidenza positiva di compatibilità per quel test, non una garanzia per ogni client o percorso produttivo.</p></article>
        <article className="info-card"><h3>3 · Firma TLS</h3><p>Verifichiamo la compatibilità con gli schemi di firma PQC candidati tramite handshake separati. La capacità osservata non dimostra che ogni client o ogni connessione di produzione selezioni sempre quello schema.</p></article>
        <article className="info-card"><h3>4 · Certificati e PKI visibile</h3><p>Classifichiamo gli algoritmi di chiave pubblica e le firme dei certificati che il server presenta. La catena osservata può essere incompleta e non equivale a un inventario di tutte le CA o dei certificati dell'organizzazione.</p></article>
      </div>
      <h3>Come interpretare i verdict</h3>
      <div className="verdict-explainer">
        <article><strong className="ready-text">READY</strong><p>TLS 1.3 e trust validi, key exchange ibrido/PQC e schema di firma PQC negoziati con successo, più evidenza di chiave pubblica e firma PQC nella catena presentata. Per il profilo più rigoroso, consultare anche <em>Strict PQC</em>.</p></article>
        <article><strong className="near-text">NEAR</strong><p>TLS 1.3 e trust validi, con almeno un segnale PQC positivo, ma senza tutte le evidenze richieste per READY. La catena può contenere elementi classici e PQC.</p></article>
        <article><strong className="far-text">FAR</strong><p>I prerequisiti fondamentali o i segnali PQC richiesti non sono stati dimostrati. FAR descrive l'evidenza raccolta, non prova automaticamente che il sistema non supporti alcuna funzionalità PQC.</p></article>
      </div>
      <div className="info-callout"><strong>Attenzione ai risultati inconcludenti.</strong> Un handshake candidato fallito non prova l'assenza del supporto: può dipendere dalla versione/provider OpenSSL dello scanner, da middlebox, routing o comportamento di rete. Le dimensioni inconcludenti, non osservate e non valutate non sono intercambiabili.</div>
      <h3>Due prospettive complementari</h3>
      <p><strong>Il profilo endpoint esterno</strong> riporta il verdict complessivo conservativo dell'endpoint. <strong>Il profilo Strict PQC</strong> applica un requisito più severo: oltre a TLS 1.3, trust, key exchange e firma PQC, richiede che le firme e le chiavi pubbliche classificate nella catena presentata siano PQC senza elementi classici o sconosciuti. Un endpoint può quindi avere un verdict esterno READY e non soddisfare il profilo strict se la catena è mista.</p>
      <h3>Limiti dell'assessment</h3>
      <ul>
        <li>È un test remoto e puntuale: un bilanciatore può instradare connessioni successive verso backend differenti.</li>
        <li>Non verifica CA interne, HSM, generazione e custodia delle chiavi, processi di emissione/revoca, firmware, codice applicativo o dati cifrati a riposo.</li>
        <li>Non valuta l'intero inventario crittografico né la crypto-agility organizzativa o il piano di migrazione.</li>
        <li>La visibilità della catena dipende dai certificati effettivamente presentati dal peer; certificati intermedi o radice non inviati non vengono presunti.</li>
        <li>Le capacità dipendono anche dal runtime crittografico dello scanner. Le primitive e gli standard PQC considerati includono ML-KEM (FIPS 203), ML-DSA (FIPS 204) e SLH-DSA (FIPS 205).</li>
      </ul>
      <p className="reference-links">Riferimenti: <a href="https://csrc.nist.gov/pubs/fips/203/final" target="_blank" rel="noopener noreferrer">NIST FIPS 203</a> · <a href="https://csrc.nist.gov/pubs/fips/204/final" target="_blank" rel="noopener noreferrer">NIST FIPS 204</a> · <a href="https://csrc.nist.gov/pubs/fips/205/final" target="_blank" rel="noopener noreferrer">NIST FIPS 205</a> · <a href="https://www.rfc-editor.org/rfc/rfc8446" target="_blank" rel="noopener noreferrer">TLS 1.3 — RFC 8446</a>.</p>
    </section>

</>}

{page === "privacy" && <>
    <section className="info-section" id="privacy" aria-labelledby="privacy-title">
      <div className="eyebrow">DATA MINIMIZATION</div>
      <h2 id="privacy-title">Privacy Policy</h2>
      <p className="info-lead">Il portale è progettato per eseguire verifiche senza creare una cronologia pubblica o applicativa dei target scansionati. Questa pagina descrive il trattamento effettuato dall'applicazione; i servizi infrastrutturali esterni hanno proprie politiche e responsabilità.</p>
      <div className="info-callout"><strong>Target delle scansioni.</strong> L'applicazione non salva hostname o URL nel database delle statistiche e non crea record individuali delle scansioni. Il target viene elaborato temporaneamente per risolvere il nome e stabilire le connessioni di test; i dettagli del risultato sono restituiti al browser che ha richiesto la scansione. Non inviare dati personali, credenziali o URL contenenti token.</div>
      <h3>Dati trattati</h3>
      <ul>
        <li><strong>Target e dati tecnici di connessione:</strong> hostname, porta e indirizzi IP risolti sono necessari per eseguire la verifica e vengono usati transitoriamente dal processo di scansione. Non sono inseriti nelle statistiche aggregate.</li>
        <li><strong>Statistiche aggregate:</strong> il portale conserva contatori giornalieri di scansioni avviate, completate e non completate, distribuzione READY/NEAR/FAR e totali/durata delle scansioni completate. Non includono hostname, URL, IP, user-agent o cronologia per singolo utente.</li>
        <li><strong>Dati restituiti al browser:</strong> il risultato contiene il target e le evidenze tecniche per consentire all'utente di consultare ed esportare il proprio report. Il browser gestisce localmente la visualizzazione e il download.</li>
        <li><strong>Metadati infrastrutturali:</strong> provider di hosting, DNS, CDN, reverse proxy e rete possono trattare indirizzi IP client, timestamp e metadati di connessione secondo le proprie configurazioni e informative.</li>
      </ul>
      <h3>Conservazione e analytics</h3>
      <p>Le statistiche aggregate giornaliere sono conservate per un massimo configurato di 400 giorni. La dashboard pubblica mostra gli ultimi 30 giorni. La raccolta inizia con l'attivazione della relativa versione del portale e non ricostruisce dati precedenti. Il portale non usa cookie di analytics e non misura visite o visitatori tramite questa funzione.</p>
      <h3>Log e fornitori</h3>
      <p>I log operativi sono destinati alla diagnosi e alla sicurezza del servizio. La configurazione di produzione deve evitare il logging dei body delle richieste di scansione e deve limitare i dati identificativi nei log. I provider esterni possono applicare log e retention indipendenti: consulta le loro informative e le impostazioni del servizio prima di utilizzare il portale in produzione.</p>
      <h3>Uso responsabile</h3>
      <p>Scansiona soltanto sistemi per i quali hai autorizzazione. Non inserire credenziali, query string, token, dati personali o informazioni riservate. Non usare il portale per sottoporre a test sistemi di terzi senza consenso.</p>
      <h3>Contatti e aggiornamenti</h3>
      {language === "it" ? <p>Per informazioni sul progetto: <a href="mailto:info@impqcready.com">info@impqcready.com</a>. Per assistenza e richieste relative al servizio: <a href="mailto:support@impqcready.com">support@impqcready.com</a>. Puoi inoltre contattare il creatore tramite <a href="https://www.linkedin.com/in/mauroscozzafava/" target="_blank" rel="noopener noreferrer">LinkedIn</a>. I recapiti email non sostituiscono l'indicazione dei dati identificativi del titolare, dei provider, delle basi giuridiche e degli eventuali trasferimenti: questi elementi dovranno essere completati e verificati prima del lancio pubblico. Questa pagina non sostituisce una verifica legale GDPR.</p> : <p>For project information: <a href="mailto:info@impqcready.com">info@impqcready.com</a>. For service support and service-related requests: <a href="mailto:support@impqcready.com">support@impqcready.com</a>. You can also contact the creator via <a href="https://www.linkedin.com/in/mauroscozzafava/" target="_blank" rel="noopener noreferrer">LinkedIn</a>. Email contact details do not replace the controller's identity, provider information, legal bases or information about any international transfers; these details must be completed and reviewed before public launch. This page does not replace a GDPR legal review.</p>}
      <p className="policy-date">Informativa del progetto · Ultimo aggiornamento: dicembre 2026</p>
    </section>

</>}

{page === "security" && <>
    <section className="info-section" id="security" aria-labelledby="security-title">
      <div className="eyebrow">SECURITY & RESPONSIBLE USE</div>
      <h2 id="security-title">Security & Responsible Disclosure</h2>
      <p className="info-lead">La sicurezza dello scanner e dei sistemi analizzati è una priorità. I'mPQCready è uno strumento di assessment TLS/PQC limitato e non un servizio di penetration testing.</p>
      <div className="info-grid">
        <article className="info-card"><h3>Destinazioni consentite</h3><p>Sono accettati soltanto target HTTPS pubblicamente instradabili. Gli indirizzi privati, loopback, link-local, metadata e gli altri range special-use vengono rifiutati dai controlli applicativi.</p></article>
        <article className="info-card"><h3>Controlli SSRF</h3><p>Il nome viene risolto e verificato prima delle connessioni; le risposte DNS non pubbliche vengono rifiutate. I redirect non vengono seguiti e il numero di indirizzi e i test sono limitati.</p></article>
        <article className="info-card"><h3>Controlli anti-abuso</h3><p>La distribuzione prevede rate limiting e limiti alle richieste simultanee a livello proxy, oltre a un limite di scansione concorrente nell'applicazione. Le policy di egress di rete devono essere attive in produzione.</p></article>
        <article className="info-card"><h3>Minimizzazione</h3><p>Le statistiche pubbliche sono aggregate. Non viene esposta una cronologia individuale delle scansioni né vengono pubblicati hostname, IP o dettagli dei target.</p></article>
      </div>
      <h3>Uso autorizzato</h3>
      <p>Utilizza lo scanner esclusivamente su sistemi che possiedi o per i quali hai un'autorizzazione esplicita. Sei responsabile di verificare che la scansione sia consentita dalle policy del proprietario e dai requisiti applicabili. Non tentare di aggirare i limiti tecnici o usare il servizio per attività disruptive.</p>
      <h3>Segnalazione responsabile di vulnerabilità</h3>
      <ol>
        <li>Non accedere, modificare, cancellare o divulgare dati di altri utenti; interrompi il test non appena hai evidenza del problema.</li>
        <li>Non pubblicare dettagli tecnici, exploit o dati sensibili in issue o discussioni pubbliche.</li>
        <li>{language === "it" ? <>Per segnalazioni di sicurezza e divulgazione responsabile, scrivi a <a href="mailto:support@impqcready.com">support@impqcready.com</a>. Per informazioni generali sul progetto: <a href="mailto:info@impqcready.com">info@impqcready.com</a>. Evita di inviare segreti, credenziali o dati personali non necessari.</> : <>For security reports and responsible disclosure, email <a href="mailto:support@impqcready.com">support@impqcready.com</a>. For general project enquiries: <a href="mailto:info@impqcready.com">info@impqcready.com</a>. Do not send secrets, credentials or unnecessary personal data.</>}</li>
        <li>Includi una descrizione riproducibile, impatto, versione/commit interessato e una prova minima non distruttiva. Evita di allegare dati personali o segreti.</li>
      </ol>
      <p>Il progetto è indipendente e al momento non dichiara un programma bug bounty, un SLA di risposta o una certificazione di sicurezza. La ricezione di una segnalazione non implica un impegno di ricompensa o una tempistica specifica; l'obiettivo è valutarla e coordinare una correzione responsabile.</p>
      
    </section>

</>}

{page === "statistics" && <>
    <PublicStatisticsSection language={language} />
</>}

{!page && <>
    <section className="creator-section" aria-label="About the creator and support">
      <article className="creator-card">
        <div className="eyebrow">ABOUT THE CREATOR</div>
        <h3>Mauro Scozzafava</h3>
        <p>I'm the creator of I'mPQCready, an independent project focused on Post-Quantum Cryptography readiness.</p>
        <p>I'm interested in cybersecurity, infrastructure security and the evolution of cryptography.</p>
        <p>I built this portal to make PQC readiness easier to understand through practical TLS and certificate assessments.</p>
        <p>My goal is to help make the transition to post-quantum security more visible and approachable.</p>
        <a className="profile-link" href="https://www.linkedin.com/in/mauroscozzafava/" target="_blank" rel="noopener noreferrer">Connect on LinkedIn ↗</a>
      </article>
      <aside className="support-card">
        <div className="eyebrow">SUPPORT THE PROJECT</div>
        <h3>Found this useful?</h3>
        <p>If I'mPQCready helps you, you can support its development with a coffee. Every contribution is appreciated.</p>
        <a className="kofi-button" href="https://ko-fi.com/mauroscozzafava" target="_blank" rel="noopener noreferrer">☕ Support on Ko-fi</a>
        <h3>Help keep I'mPQCready independent and accessible.</h3>
        <p>I'mPQCready is an independent project. Support from organizations can help cover hosting and infrastructure costs, keeping the portal available and accessible to everyone.</p>
        <p>Organizations interested in infrastructure support, hosting credits or technical partnerships are welcome to get in touch. The project's assessment methodology, results and technical decisions remain independent of any sponsor.</p>
        <a className="profile-link" href="https://www.linkedin.com/in/mauroscozzafava/" target="_blank" rel="noopener noreferrer">Discuss infrastructure support ↗</a>
      </aside>
    </section>
</>}

    <footer><strong>I'mPQCready</strong> · Independent Post-Quantum Readiness Assessment · Scansioni da eseguire solo su sistemi per cui si dispone di autorizzazione.</footer>
  </main>, language) as React.ReactElement;
}
const rootElement = document.getElementById("pqc-root");
if (rootElement) createRoot(rootElement).render(<PqcApp />);
