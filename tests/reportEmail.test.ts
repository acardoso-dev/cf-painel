// E-mail do relatório: o PDF precisa sair em bytes. Em texto base64, o Email Service
// codificou o conteúdo de novo (quoted-printable) e o anexo chegou ilegível.

import { describe, expect, it } from "vitest";
import { emailReport } from "../src/reports/index";

const pdf = new TextEncoder().encode(`%PDF-1.7\n${"x".repeat(2000)}\n%%EOF\n`);
const d = (cur: number) => ({ cur, prev: 0 });
const model = {
  meta: { title: "Relatório Semanal", scope: "exemplo.com", periodLabel: "07/12 – 14/12", lang: "pt" },
  exec: {
    totals: { events: d(10), mitigated: d(8), monitored: d(0), passed: d(2), escaped: d(0), reached: d(0), ips: d(3) },
    efficacy: { pct: 100 },
    risks: [],
  },
} as any;

function fakeEnv() {
  const sent: any[] = [];
  return { env: { EMAIL: { send: async (m: any) => { sent.push(m); return { messageId: "1" }; } } } as any, sent };
}

describe("emailReport", () => {
  it("anexa o PDF em bytes, por padrão", async () => {
    const { env, sent } = fakeEnv();
    await emailReport(env, ["a@exemplo.com", "b@exemplo.com"], "waf@exemplo.com", model, pdf, "r.pdf", "");
    expect(sent).toHaveLength(2);
    for (const m of sent) {
      const att = m.attachments[0];
      expect(att.content).toBeInstanceOf(ArrayBuffer);
      expect(new TextDecoder().decode(new Uint8Array(att.content).subarray(0, 5))).toBe("%PDF-");
      expect(att).toMatchObject({ type: "application/pdf", disposition: "attachment", filename: "r.pdf" });
    }
    expect(sent[0].attachments[0].content).not.toBe(sent[1].attachments[0].content); // cópia própria por envio
  });

  it("recusa PDF inválido sem enviar", async () => {
    const { env, sent } = fakeEnv();
    await expect(emailReport(env, ["a@exemplo.com"], "waf@exemplo.com", model, new Uint8Array(10), "r.pdf", "")).rejects.toThrow();
    expect(sent).toHaveLength(0);
  });
});
