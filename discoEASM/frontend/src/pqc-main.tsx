import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "./pqc.css";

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

function PublicStatisticsSection() {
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

  return <section className="public-statistics" id="statistics" aria-labelledby="statistics-title">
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
  </section>;
}

export function PqcApp() {
  const page = new URLSearchParams(window.location.search).get("page");\n  const [target, setTarget] = useState("");
  const [port, setPort] = useState("");
  const [result, setResult] = useState<Result | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [exporting, setExporting] = useState<"html" | "pdf" | null>(null);

  async function scan(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true); setError(""); setResult(null);
    try {
      const response = await fetch("/api/public/pqc-readiness", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target, ...(port ? { port: Number(port) } : {}) })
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
        body: JSON.stringify({ scan_result: result })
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
    ["Validità certificato", String(result.summary.certificate_trust ?? "Non verificata")],
    ["PQC key exchange", result.summary.pqc_hybrid_key_exchange ? "Supportato" : "Non osservato"],
    ["PQC signature scheme", result.summary.pqc_signature_scheme_accepted ? "Supportato" : "Non osservato"],
    ["Firma certificato PQC", String(result.summary.pqc_certificate_signature ?? "Non verificata")],
    ["Public key certificato PQC", String(result.summary.pqc_certificate_public_key ?? "Non verificata")],
    ["Indicatori PKI pubblica", String(result.summary.pki_public_indicators ?? "Non verificati")]
  ] : [];

  return <main className="pqc-shell">
    <header className="pqc-header"><a className="brand-lockup" href="/" aria-label="I'mPQCready home"><img src="/impqcready-mark.svg" alt="" /><span className="brand-name">I’m<span>PQC</span>ready</span></a><span className="brand-subtitle">PQC READINESS PORTAL</span><nav className="site-nav" aria-label="Navigazione principale"><a href="/">Home</a><a href="/?page=methodology">Methodology</a><a href="/?page=knowledge">Knowledge</a><a href="/?page=technical">Technical</a><a href="/?page=privacy">Privacy</a><a href="/?page=security">Security</a><a href="/?page=statistics">Statistics</a></nav><span className="public-tag">PUBLIC ASSESSMENT</span></header>
{!page && <>\n    <section className="hero">
      <div className="eyebrow">POST-QUANTUM CRYPTOGRAPHY</div>
      <h1>Quanto è pronto il tuo<br/><em>percorso verso il PQC?</em></h1>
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
        <p><strong>La tua privacy è una priorità.</strong> Non memorizziamo gli URL o gli hostname nei database e nelle statistiche dell'applicazione. Il target viene elaborato temporaneamente per eseguire l'analisi; conserviamo soltanto statistiche aggregate, senza riferimenti ai sistemi analizzati. I provider infrastrutturali possono trattare metadati di connessione secondo le proprie policy: consulta la nostra <a href="#privacy">Privacy Policy</a>.</p>
      </div>
      {busy && <div className="progress"><span/> Verifica protocolli, certificato e negoziazione PQC…</div>}
      {error && <div className="error">{error}</div>}
    </section>
    {result && <section className="results">
      <div className="verdict-card">
        <div><div className="eyebrow">VALUTAZIONE COMPLESSIVA</div><h2>{statusLabel}</h2><p>{result.target.host}:{result.target.port} · {result.scanned_at ? new Date(result.scanned_at).toLocaleString() : "Appena completata"}</p></div>
        <div className="verdict-note">
          {result.verdict === "ready" ? "Segnali PQC completi osservati sull'endpoint." : result.verdict === "near" ? "Sono presenti alcuni prerequisiti e segnali PQC, ma restano lacune." : "L'endpoint non dimostra ancora una postura PQC sufficientemente avanzata."}
          {result.verdict_reasons?.length ? <ul className="verdict-reasons">{result.verdict_reasons.map((reason, index) => <li key={index}>{reason}</li>)}</ul> : null}
        </div>
      </div>
      <h3>Indicatori principali</h3>
      <div className="check-grid">{checks.map(([name,value])=><article className="check" key={name}><span>{name}</span><strong>{value}</strong></article>)}</div>
      <div className="export-actions" aria-label="Esporta report">
        <div><strong>Esporta assessment</strong><small>Report con riepilogo, evidenze, finding e limiti.</small></div>
        <button type="button" onClick={() => exportReport("pdf")} disabled={exporting !== null}>{exporting === "pdf" ? "GENERAZIONE PDF…" : "↓ PDF"}</button>
        <button type="button" className="secondary" onClick={() => exportReport("html")} disabled={exporting !== null}>{exporting === "html" ? "GENERAZIONE HTML…" : "↓ HTML"}</button>
      </div>
      {result.readiness_profiles?.profiles && <><h3>Profili di readiness</h3>
        <div className="check-grid">{Object.entries(result.readiness_profiles.profiles).map(([name, item]) =>
          <article className="check" key={name}><span>{name.replaceAll("_", " ")}</span><strong>{item.status}</strong><small>{item.description}</small></article>
        )}</div>
      </>}
      {result.readiness_profiles?.dimensions && <><h3>Readiness per dimensione</h3>
        <div className="check-grid">{Object.entries(result.readiness_profiles.dimensions).map(([name, item]) =>
          <article className="check" key={name}><span>{name.replaceAll("_", " ")}</span><strong>{item.status}</strong><small>{item.evidence.join(" · ")}</small></article>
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
    

</>}\n\n{page === "knowledge" && <>\n    <section className="info-section" id="knowledge" aria-labelledby="knowledge-title">
      <div className="eyebrow">LEARN THE PQC TRANSITION</div>
      <h2 id="knowledge-title">PQC Knowledge Center</h2>
      <p className="info-lead">Una guida pratica per capire perché la crittografia post-quantistica è importante, quali standard stanno emergendo e cosa può (e non può) dirci un test TLS remoto.</p>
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
</>}\n\n{page === "technical" && <>\n    <section className="info-section" id="technical" aria-labelledby="technical-title">
      <div className="eyebrow">UNDER THE HOOD</div>
      <h2 id="technical-title">Technical Information</h2>
      <p className="info-lead">I'mPQCready è un portale pubblico autonomo per l'assessment TLS/PQC. Questa panoramica descrive i componenti e le interfacce della versione corrente, senza confonderli con il prodotto discoEASM completo.</p>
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
      <p className="reference-links"><a href="https://github.com/mkalilord-byte/discoEASM/tree/feature/pqc-readiness-portal" target="_blank" rel="noopener noreferrer">Codice sorgente · branch del portale</a> · <a href="https://github.com/mkalilord-byte/discoEASM/actions" target="_blank" rel="noopener noreferrer">Workflow CI</a> · <a href="https://www.rfc-editor.org/rfc/rfc8446" target="_blank" rel="noopener noreferrer">TLS 1.3 RFC 8446</a>.</p>
    </section>
</>}\n\n{page === "methodology" && <>\n    <section className="info-section" id="methodology" aria-labelledby="methodology-title">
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
        <article><strong className="ready-text">READY</strong><p>TLS 1.3 e trust validi, key exchange ibrido/PQC e schema di firma PQC negoziati con successo, più evidenza di chiave pubblica e firma PQC nella catena presentata. Per il profilo più rigoroso, consultare anche <em>strict_full_pqc</em>.</p></article>
        <article><strong className="near-text">NEAR</strong><p>TLS 1.3 e trust validi, con almeno un segnale PQC positivo, ma senza tutte le evidenze richieste per READY. La catena può contenere elementi classici e PQC.</p></article>
        <article><strong className="far-text">FAR</strong><p>I prerequisiti fondamentali o i segnali PQC richiesti non sono stati dimostrati. FAR descrive l'evidenza raccolta, non prova automaticamente che il sistema non supporti alcuna funzionalità PQC.</p></article>
      </div>
      <div className="info-callout"><strong>Attenzione ai risultati inconcludenti.</strong> Un handshake candidato fallito non prova l'assenza del supporto: può dipendere dalla versione/provider OpenSSL dello scanner, da middlebox, routing o comportamento di rete. Le dimensioni <em>inconclusive</em>, <em>not_observed</em> e <em>not_assessed</em> non sono intercambiabili.</div>
      <h3>Due prospettive complementari</h3>
      <p><strong>external_endpoint</strong> riporta il verdict complessivo conservativo dell'endpoint. <strong>strict_full_pqc</strong> applica un requisito più severo: oltre a TLS 1.3, trust, key exchange e firma PQC, richiede che le firme e le chiavi pubbliche classificate nella catena presentata siano PQC senza elementi classici o sconosciuti. Un endpoint può quindi avere un verdict esterno READY e non soddisfare il profilo strict se la catena è mista.</p>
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

</>}\n\n{page === "privacy" && <>\n    <section className="info-section" id="privacy" aria-labelledby="privacy-title">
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
      <p>Per domande sul progetto o richieste relative alla privacy, contatta il creatore tramite <a href="https://www.linkedin.com/in/mauroscozzafava/" target="_blank" rel="noopener noreferrer">LinkedIn</a>. Questa informativa dovrà essere aggiornata con i dati effettivi del titolare, i recapiti dedicati, i provider scelti, le basi giuridiche e gli eventuali trasferimenti prima del lancio pubblico. Non sostituisce una verifica legale GDPR.</p>
      <p className="policy-date">Informativa del progetto · Ultimo aggiornamento: dicembre 2026</p>
    </section>

</>}\n\n{page === "security" && <>\n    <section className="info-section" id="security" aria-labelledby="security-title">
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
        <li>Invia una segnalazione privata tramite <a href="https://github.com/mkalilord-byte/discoEASM/security/advisories/new" target="_blank" rel="noopener noreferrer">GitHub Security Advisories</a> se la funzione di private vulnerability reporting è disponibile per il repository. In alternativa, contatta il creatore tramite <a href="https://www.linkedin.com/in/mauroscozzafava/" target="_blank" rel="noopener noreferrer">LinkedIn</a> per concordare un canale riservato prima di condividere dettagli.</li>
        <li>Includi una descrizione riproducibile, impatto, versione/commit interessato e una prova minima non distruttiva. Evita di allegare dati personali o segreti.</li>
      </ol>
      <p>Il progetto è indipendente e al momento non dichiara un programma bug bounty, un SLA di risposta o una certificazione di sicurezza. La ricezione di una segnalazione non implica un impegno di ricompensa o una tempistica specifica; l'obiettivo è valutarla e coordinare una correzione responsabile.</p>
      <p className="reference-links"><a href="https://github.com/mkalilord-byte/discoEASM" target="_blank" rel="noopener noreferrer">Repository e codice sorgente</a> · <a href="https://github.com/mkalilord-byte/discoEASM/security" target="_blank" rel="noopener noreferrer">Security del repository</a>.</p>
    </section>

</>}\n\n{page === "statistics" && <>\n    <PublicStatisticsSection />
</>}\n\n{!page && <>\n    <section className="creator-section" aria-label="About the creator and support">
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
</>}\n\n    <footer><strong>I'mPQCready</strong> · Independent Post-Quantum Readiness Assessment · Scansioni da eseguire solo su sistemi per cui si dispone di autorizzazione.</footer>
  </main>;
}
const rootElement = document.getElementById("pqc-root");
if (rootElement) createRoot(rootElement).render(<PqcApp />);
