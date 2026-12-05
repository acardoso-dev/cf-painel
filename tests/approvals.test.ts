import { describe, expect, it } from "vitest";
import { approvalRequired } from "../src/approvals";
import { riskOf } from "../src/writeRoutes";
import { isRiskySetting } from "../src/write";

describe("approvalRequired", () => {
  it("um único analista (e-mail exato) não tem quem aprove: dispensa", () => {
    expect(approvalRequired({ ANALYSTS: "ana@empresa.com" } as any)).toBe(false);
  });
  it("dois ou mais analistas, domínio ou grupo: exige", () => {
    expect(approvalRequired({ ANALYSTS: "ana@empresa.com,bia@empresa.com" } as any)).toBe(true);
    expect(approvalRequired({ ANALYSTS: "@empresa.com" } as any)).toBe(true);
    expect(approvalRequired({ ANALYSTS: "group:soc" } as any)).toBe(true);
  });
  it("RISKY_APPROVAL=false desliga", () => {
    expect(approvalRequired({ ANALYSTS: "@empresa.com", RISKY_APPROVAL: "false" } as any)).toBe(false);
  });
});

describe("riskOf", () => {
  const env = { DB: { prepare: () => ({ bind: () => ({ first: async () => ({ content: "1.1.1.1" }) }) }) } } as any;
  const id = "a".repeat(32);
  it("marca whitelist, skip, SSL fraco e troca de destino DNS", async () => {
    expect(await riskOf(env, "z", { kind: "ip-rules", method: "POST", target: "", body: { mode: "whitelist" } })).toBeTruthy();
    expect(await riskOf(env, "z", { kind: "waf-rules", method: "POST", target: "", body: { action: "skip" } })).toBeTruthy();
    expect(await riskOf(env, "z", { kind: "settings", method: "PATCH", target: "ssl", body: { value: "off" } })).toBeTruthy();
    expect(await riskOf(env, "z", { kind: "dns", method: "PATCH", target: id, body: { content: "6.6.6.6" } })).toBeTruthy();
  });
  it("não marca ações comuns", async () => {
    expect(await riskOf(env, "z", { kind: "ip-rules", method: "POST", target: "", body: { mode: "block" } })).toBeNull();
    expect(await riskOf(env, "z", { kind: "waf-rules", method: "POST", target: "", body: { action: "block" } })).toBeNull();
    expect(await riskOf(env, "z", { kind: "settings", method: "PATCH", target: "ssl", body: { value: "strict" } })).toBeNull();
    expect(await riskOf(env, "z", { kind: "dns", method: "PATCH", target: id, body: { content: "1.1.1.1", ttl: 300 } })).toBeNull();
  });
  it("isRiskySetting cobre SSL, nível de segurança e TLS mínimo", () => {
    expect(isRiskySetting("security_level", "essentially_off")).toBe(true);
    expect(isRiskySetting("min_tls_version", "1.0")).toBe(true);
    expect(isRiskySetting("min_tls_version", "1.2")).toBe(false);
  });
});
