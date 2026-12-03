import { describe, expect, it, vi } from "vitest";

const cfWriteCalls: any[] = [];
vi.mock("../src/cf", () => ({ cfWrite: async (_env: any, method: string, path: string, body: any) => { cfWriteCalls.push({ method, path, body }); return {}; } }));
const auditCalls: any[] = [];
vi.mock("../src/write", () => ({ audit: async (...args: any[]) => { auditCalls.push(args); } }));
vi.mock("../src/sync", () => ({ syncZoneConfig: async () => {} }));

import { autoTrustLogin } from "../src/panelTrust";

function fakeEnv(expression: string, action = "managed_challenge") {
  const rule = { id: "rule1", ruleset_id: "rs1", expression, description: "Auto-confiança do painel — IP/ASN atualizado a cada login", enabled: 1, ref: null };
  return {
    ALLOW_WRITE: "true",
    DB: {
      prepare: (sql: string) => ({
        bind: (..._args: unknown[]) => ({
          first: async () => (sql.includes("FROM zones") ? { id: "zone1" } : sql.includes("FROM rules") ? (action === "managed_challenge" ? rule : null) : null),
        }),
      }),
    },
  } as any;
}

describe("autoTrustLogin", () => {
  it("acrescenta o IP novo à lista existente, preservando o resto da expressão", async () => {
    cfWriteCalls.length = 0; auditCalls.length = 0;
    const expr = '(http.host in {"waf.gr-cyber.dev"} and not ip.src in {201.17.84.22} and not ip.src.asnum in {28573})';
    const env = fakeEnv(expr);
    await autoTrustLogin(env, "waf.gr-cyber.dev", "ana@empresa.com", "189.6.140.9");
    expect(cfWriteCalls).toHaveLength(1);
    expect(cfWriteCalls[0].body.expression).toContain("not ip.src in {201.17.84.22 189.6.140.9}");
    expect(cfWriteCalls[0].body.expression).toContain("ip.src.asnum in {28573}"); // ASN preservado
    expect(auditCalls).toHaveLength(1);
  });

  it("não faz nada se o IP já está na lista", async () => {
    cfWriteCalls.length = 0;
    const expr = '(http.host in {"waf.gr-cyber.dev"} and not ip.src in {201.17.84.22})';
    const env = fakeEnv(expr);
    await autoTrustLogin(env, "waf.gr-cyber.dev", "ana@empresa.com", "201.17.84.22");
    expect(cfWriteCalls).toHaveLength(0);
  });

  it("não mexe se a regra encontrada não existe (ação diferente de managed_challenge)", async () => {
    cfWriteCalls.length = 0;
    const env = fakeEnv('(http.host in {"waf.gr-cyber.dev"} and not ip.src in {201.17.84.22})', "block");
    await autoTrustLogin(env, "waf.gr-cyber.dev", "ana@empresa.com", "9.9.9.9");
    expect(cfWriteCalls).toHaveLength(0);
  });

  it("não mexe se a regra é de outro host", async () => {
    cfWriteCalls.length = 0;
    const expr = '(http.host in {"outro.exemplo.com"} and not ip.src in {201.17.84.22})';
    const env = fakeEnv(expr);
    await autoTrustLogin(env, "waf.gr-cyber.dev", "ana@empresa.com", "9.9.9.9");
    expect(cfWriteCalls).toHaveLength(0);
  });

  it("ignora sem ALLOW_WRITE", async () => {
    cfWriteCalls.length = 0;
    const env = fakeEnv('(http.host in {"waf.gr-cyber.dev"} and not ip.src in {201.17.84.22})');
    env.ALLOW_WRITE = "false";
    await autoTrustLogin(env, "waf.gr-cyber.dev", "ana@empresa.com", "9.9.9.9");
    expect(cfWriteCalls).toHaveLength(0);
  });
});
