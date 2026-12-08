// @vitest-environment jsdom
import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, cleanup } from "@testing-library/react";
import { PqcApp } from "./pqc-main";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  window.localStorage.clear();
});

describe("PQC readiness portal results", () => {
  it("renders verdict, indicators and all technical evidence returned by the API", async () => {
    const payload = {
      target: { host: "example.com", port: 443, scheme: "https" },
      verdict: "near",
      verdict_reasons: ["TLS 1.3 non è stato osservato.", "La catena TLS non è stata validata come trusted."],
      summary: {
        tls13: true,
        certificate_trust: "valid",
        pqc_hybrid_key_exchange: true,
        pqc_signature_scheme_accepted: false,
        pqc_certificate_signature: "classical_signature_observed",
        pqc_certificate_public_key: "classical_public_key_observed",
        pki_public_indicators: "public certificate evidence only"
      },
      tls: {
        protocols: [{ version: "TLSv1.3", status: "negotiated" }],
        certificate: { certificates: [{ subject_cn: "example.com" }] },
        certificate_trust: { status: "valid" }
      },
      cipher_enumeration: { protocol: "TLSv1.2", accepted: [{ name: "ECDHE-RSA-AES128-GCM-SHA256" }] },
      http: { reachable: true, status_code: 200, headers: { "strict-transport-security": "max-age=31536000" } },
      post_quantum: {
        certificate_signatures: { verdict: "classical_signature_observed" },
        certificate_public_keys: { verdict: "classical_public_key_observed" }
      },
      tls13_negotiation: {
        key_exchange: { pq_hybrid_groups: ["X25519MLKEM768"] },
        cipher_suites: { negotiated_candidates: ["TLS_AES_128_GCM_SHA256"] },
        signature_schemes: { pq_signature_schemes: [] },
        scanner_runtime: { version: "OpenSSL 3.5.0" }
      },
      findings: [{ id: "pqc-classical-certificate-signature", title: "Classical certificate signature observed" }],
      limitations: ["External endpoint assessment only."],
      scanned_at: "2026-12-07T10:00:00Z",
      readiness_profiles: {
        profiles: {
          external_endpoint: { status: "not_observed", description: "External endpoint profile." },
          strict_full_pqc: { status: "inconclusive", description: "Strict profile." }
        },
        dimensions: {
          key_exchange: { status: "not_observed", evidence: ["not_observed"] }
        }
      }
    };

    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => payload
    });
    vi.stubGlobal("fetch", fetchMock);

    window.localStorage.setItem("impqcready-language", "it");
    render(<PqcApp />);
    fireEvent.change(screen.getByLabelText("Hostname o URL HTTPS"), {
      target: { value: "  HTTPS://example.com/  " }
    });
    fireEvent.submit(screen.getByRole("button", { name: /ANALIZZA/ }).closest("form")!);

    await screen.findByText("NEAR");
    expect(fetchMock).toHaveBeenCalledWith("/api/public/pqc-readiness", expect.objectContaining({ body: JSON.stringify({ target: "example.com" }) }));
    expect(screen.getAllByText("Non osservato").length).toBeGreaterThan(0);
    expect(screen.getByText("Inconcludente")).toBeTruthy();
    expect(screen.getByText("Firma classica osservata")).toBeTruthy();
    expect(screen.getByText("Chiave pubblica classica osservata")).toBeTruthy();
    expect(screen.getByText("Solo evidenze del certificato pubblico")).toBeTruthy();
    expect(screen.getByText("Endpoint esterno")).toBeTruthy();
    expect(screen.getByText("PQC completo rigoroso")).toBeTruthy();
    expect(document.body.textContent).toContain("La tua privacy è una priorità.");
    expect(document.body.textContent).toContain("TLS 1.3 non è stato osservato.");
    const visibleStatusCards = Array.from(document.querySelectorAll(".check-grid")).map((card) => card.textContent ?? "").join(" ");
    expect(visibleStatusCards).not.toContain("not_observed");
    expect(visibleStatusCards).not.toContain("inconclusive");
    fireEvent.click(screen.getByRole("button", { name: "EN" }));
    expect(screen.getAllByText("Not observed").length).toBeGreaterThan(0);
    expect(screen.getByText("Inconclusive")).toBeTruthy();
    expect(screen.getByText("Classical signature observed")).toBeTruthy();
    expect(screen.getByText("Classical public key observed")).toBeTruthy();
    expect(screen.getByText("Public certificate evidence only")).toBeTruthy();
    expect(screen.getByText("External endpoint")).toBeTruthy();
    expect(screen.getByText("Strict full PQC")).toBeTruthy();
    expect(document.body.textContent).toContain("Your privacy comes first.");
    expect(document.body.textContent).toContain("We do not store URLs or hostnames in application databases or statistics.");
    expect(document.body.textContent).toContain("TLS 1.3 was not observed.");
    expect(document.body.textContent).toContain("The TLS certificate chain was not validated as trusted.");
    expect(document.body.textContent).not.toContain("La tua privacy è una priorità.");
    const visibleAssessmentReasons = Array.from(document.querySelectorAll(".verdict-reasons")).map((list) => list.textContent ?? "").join(" ");
    expect(visibleAssessmentReasons).not.toContain("TLS 1.3 non è stato osservato.");
    fireEvent.click(screen.getByRole("button", { name: "IT" }));
    expect(screen.getByText("TLS 1.3 cipher suite")).toBeTruthy();
    expect(screen.getByText("Scanner runtime e capacità locali")).toBeTruthy();
    expect(screen.getByText("Report tecnico completo (JSON)")).toBeTruthy();
    expect(screen.getByRole("button", { name: "↓ PDF" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "↓ HTML" })).toBeTruthy();

    await waitFor(() => {
      const rendered = document.body.textContent || "";
      expect(rendered).toContain("TLS_AES_128_GCM_SHA256");
      expect(rendered).toContain("X25519MLKEM768");
      expect(rendered).toContain("ECDHE-RSA-AES128-GCM-SHA256");
      expect(rendered).toContain("Classical certificate signature observed");
      expect(rendered).toContain("External endpoint assessment only.");
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});

describe("information page localization", () => {
  it("renders methodology and technical page copy in English", () => {
    window.localStorage.setItem("impqcready-language", "en");
    window.history.replaceState({}, "", "/?page=methodology");
    const methodology = render(<PqcApp />);
    expect(document.body.textContent).toContain("Beware of inconclusive results.");
    expect(document.body.textContent).toContain("A failed candidate handshake does not prove that support is absent:");
    expect(document.body.textContent).toContain("Inconclusive, not observed and not assessed dimensions are not interchangeable.");
    expect(document.body.textContent).not.toContain("Un handshake candidato fallito");
    methodology.unmount();

    window.history.replaceState({}, "", "/?page=technical");
    const technical = render(<PqcApp />);
    expect(document.body.textContent).toContain("Testing and verifiability");
    expect(document.body.textContent).toContain("The repository includes automated backend/frontend tests and a local TLS lab");
    expect(document.body.textContent).toContain("The lab tests do not require scans of Internet hosts.");
    expect(document.body.textContent).not.toContain("Il repository include test automatici backend/frontend");
  });
});
