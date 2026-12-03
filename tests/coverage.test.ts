import { describe, expect, it } from "vitest";
import { zoneCoverage } from "../src/coverage";

// D1 minimalista: cada prepare().bind() guarda a SQL; batch() despacha pelo texto da query.
function fakeDb(dnsRows: any[], evRows: any[]) {
  const stmt = (sql: string) => ({
    sql,
    bind: (..._args: unknown[]) => ({ sql, _args }),
  });
  return {
    prepare: (sql: string) => stmt(sql),
    batch: async (stmts: { sql: string }[]) =>
      stmts.map((s) => ({ results: s.sql.includes("FROM dns_records") ? dnsRows : evRows })),
  } as any;
}

describe("zoneCoverage", () => {
  it("classifica fora_do_proxy, sem_eventos, coberto e nao_declarado", async () => {
    const env = {
      DB: fakeDb(
        [
          { name: "www.exemplo.com", type: "A", proxied: 1 },
          { name: "api.exemplo.com", type: "A", proxied: 1 },
          { name: "mail.exemplo.com", type: "A", proxied: 0 },
        ],
        [
          { host: "www.exemplo.com", n: 10, suspicious: 2, mitigated: 1, last: "2026-12-01T00:00:00Z" },
          { host: "old.exemplo.com", n: 3, suspicious: 0, mitigated: 0, last: "2026-12-01T00:00:00Z" },
        ],
      ),
    } as any;

    const r = await zoneCoverage(env, "zone1", 24);
    const byHost = new Map(r.hosts.map((h) => [h.host, h]));

    expect(byHost.get("www.exemplo.com")?.status).toBe("coberto");
    expect(byHost.get("api.exemplo.com")?.status).toBe("sem_eventos");
    expect(byHost.get("mail.exemplo.com")?.status).toBe("fora_do_proxy");
    expect(byHost.get("old.exemplo.com")?.status).toBe("nao_declarado");

    expect(r.totals.declared).toBe(3);
    expect(r.totals.covered).toBe(1);
    expect(r.totals.blind).toBe(2); // api (sem_eventos) + mail (fora_do_proxy)
    expect(r.totals.undeclared).toBe(1);
  });

  it("não duplica host com registros A e AAAA", async () => {
    const env = {
      DB: fakeDb(
        [
          { name: "dup.exemplo.com", type: "A", proxied: 1 },
          { name: "dup.exemplo.com", type: "AAAA", proxied: 1 },
        ],
        [],
      ),
    } as any;
    const r = await zoneCoverage(env, "zone1", 24);
    expect(r.hosts.filter((h) => h.host === "dup.exemplo.com")).toHaveLength(1);
  });
});
