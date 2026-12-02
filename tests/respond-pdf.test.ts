import { describe, expect, it } from "vitest";
import { renderIncidentPdf } from "../src/respond";
import type { PdfBrand } from "../src/branding";

// PNG 1x1 válido (logo mínima), só para exercitar o caminho de embutir a logo no PDF.
const PNG_1PX = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=", "base64");

function fakeDet(overrides: Partial<Record<string, unknown>> = {}) {
  const incident = {
    id: 33, title: "Gather Victim Host Information: Software e Wordlist Scanning a partir de 103.4.250.208",
    severity: "Alta", status: "active", classification: "", zone_name: "gr-cyber.dev", zone_id: "zone1",
    first_seen: "2026-12-01T01:05:07Z", last_seen: "2026-12-01T01:05:09Z",
    events: 35, mitigated: 21, exposed: 0, assigned_to: null,
    techniques: ["T1592.002", "T1595.003"], hosts: ["shop.gr-cyber.dev"], ips: ["103.4.250.208"],
    ...overrides,
  };
  return {
    incident,
    activity: [
      { at: "2026-12-01T01:10:11.285Z", actor: "sistema", type: "status", text: "Incidente criado pela correlação por IP." },
      { at: "2026-12-01T01:10:20.691Z", actor: "alan.cardoso@acardoso.dev", type: "status", text: "Status: Novo -> Em andamento" },
      { at: "2026-12-02T23:11:44.544Z", actor: "alan.cardoso@acardoso.dev", type: "comment", text: "Evidências preservadas (35 eventos, SHA-256 0e18d2c0fc596208)" },
    ],
    evidence: {
      ips: [{ value: "103.4.250.208", country: "US", asn: "9009", n: 35 }],
      uris: [
        { value: "shop.gr-cyber.dev/ftp/backup-2026-10.sql.bak", n: 1, origin_2xx: 0 },
        { value: "shop.gr-cyber.dev/ftp/package.json.bak", n: 1, origin_2xx: 0 },
      ],
      uas: [{ value: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", n: 35 }],
    },
    verdicts: [],
    response: { blockRule: "(ip.src in {103.4.250.208})", note: "" },
  } as unknown as NonNullable<Awaited<ReturnType<typeof import("../src/incidents").incidentDetail>>>;
}

const fakePlaybook = () => ({
  steps: [
    { id: "c1", phase: "contencao" as const, text: "Confirmar o incidente e registrar horário e fonte da detecção", done: true, by: "alan.cardoso@acardoso.dev", at: "2026-12-01T01:10:20.691Z" },
    { id: "c2", phase: "contencao" as const, text: "Simular o impacto e bloquear/desafiar os IPs ou ASN atacantes no WAF", done: false },
    { id: "e1", phase: "erradicacao" as const, text: "Verificar se alguma requisição suspeita foi respondida com 2xx pela origem", done: false },
  ],
});

describe("renderIncidentPdf", () => {
  it("gera um PDF válido com resumo por IA disponível e logo", async () => {
    const brand: PdfBrand = { logo: { bytes: PNG_1PX, mime: "image/png" }, font: null };
    const ai = { available: true, summary: "Scanner tentou localizar backups e arquivos de configuração expostos. Risco baixo: maior parte mitigada pelo WAF.", note: "Sugestão gerada por IA, com dados mascarados. Revise antes de usar." };
    const bytes = await renderIncidentPdf(33, fakeDet(), fakePlaybook(), ai, brand, "alan.cardoso@acardoso.dev");
    expect(Buffer.from(bytes.slice(0, 5)).toString("latin1")).toBe("%PDF-");
    expect(bytes.byteLength).toBeGreaterThan(1000);
  });

  it("gera um PDF válido sem IA disponível, sem logo e sem vereditos/playbook", async () => {
    const ai = { available: false, reason: "config", message: "o binding do Workers AI (AI) não está configurado.", hint: "Descomente [ai] no wrangler.toml." };
    const bytes = await renderIncidentPdf(34, fakeDet({ exposed: 5 }), { steps: [] }, ai, null, "ana@empresa.com");
    expect(Buffer.from(bytes.slice(0, 5)).toString("latin1")).toBe("%PDF-");
  });
});
