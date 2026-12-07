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
  const [target, setTarget] = useState("");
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
    <header className="pqc-header"><a className="brand-lockup" href="/" aria-label="I'mPQCready home"><img src="/impqcready-mark.svg" alt="" /><span className="brand-name">I’m<span>PQC</span>ready</span></a><span className="brand-subtitle">PQC READINESS PORTAL</span><a className="statistics-nav" href="#statistics">Statistics</a><span className="public-tag">PUBLIC ASSESSMENT</span></header>
    <section className="hero">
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
        <p><strong>La tua privacy è una priorità.</strong> Non salviamo né registriamo gli URL o gli hostname che invii per la scansione. Il target viene utilizzato temporaneamente per eseguire l'analisi; conserviamo soltanto statistiche aggregate e anonime, senza riferimenti ai sistemi analizzati.</p>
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
    <PublicStatisticsSection />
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
      </aside>
    </section>
    <footer><strong>I'mPQCready</strong> · Independent Post-Quantum Readiness Assessment · Scansioni da eseguire solo su sistemi per cui si dispone di autorizzazione.</footer>
  </main>;
}
const rootElement = document.getElementById("pqc-root");
if (rootElement) createRoot(rootElement).render(<PqcApp />);
