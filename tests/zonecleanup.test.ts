import { describe, expect, it } from "vitest";
import { purgeZoneStep, unblockZone } from "../src/zonecleanup";
import type { Principal } from "../src/authz";

// D1 falso, genérico o bastante para as SQLs usadas por purgeZoneStep/unblockZone (e pelas chamadas de
// auditoria/alerta que elas disparam por baixo): tabelas em memória, filtradas por zone_id (ou por id,
// para "zones"), com DELETE/SELECT/INSERT simples. Qualquer SQL não reconhecida vira um no-op inofensivo,
// em vez de derrubar o teste — o alvo aqui é o comportamento de zonecleanup.ts, não simular o D1 inteiro.
function fakeDb(seed: Record<string, Record<string, unknown>[]>) {
  const tables = new Map<string, Record<string, unknown>[]>(Object.entries(seed).map(([k, v]) => [k, [...v]]));
  const rowsOf = (t: string) => tables.get(t) ?? (tables.set(t, []), tables.get(t)!);

  function exec(sql: string, args: unknown[]): { results: Record<string, unknown>[]; changes: number } {
    const del = sql.match(/^DELETE FROM (\w+)/);
    const ins = sql.match(/^INSERT INTO (\w+)/);
    const sel = sql.match(/^SELECT .*? FROM (\w+)/s);

    if (del) {
      const table = del[1];
      const rows = rowsOf(table);
      const pk = table === "zones" ? "id" : /WHERE id = \?/.test(sql) ? "id" : "zone_id";
      const before = rows.length;
      if (/WHERE rowid IN \(SELECT rowid FROM \w+ WHERE zone_id = \? LIMIT \?\)/.test(sql)) {
        const [zoneId, limit] = args as [string, number];
        let n = 0;
        for (let i = rows.length - 1; i >= 0 && n < limit; i--) if (rows[i].zone_id === zoneId) { rows.splice(i, 1); n++; }
      } else if (/WHERE incident_id IN \(SELECT id FROM incidents WHERE zone_id = \?\)/.test(sql)) {
        const [zoneId] = args as [string];
        const incIds = new Set(rowsOf("incidents").filter((r) => r.zone_id === zoneId).map((r) => r.id));
        for (let i = rows.length - 1; i >= 0; i--) if (incIds.has(rows[i].incident_id)) rows.splice(i, 1);
      } else if (args.length) {
        const [key] = args as [string];
        for (let i = rows.length - 1; i >= 0; i--) if (rows[i][pk] === key) rows.splice(i, 1);
      } else {
        rows.length = 0;
      }
      return { results: [], changes: before - rows.length };
    }
    if (ins) {
      const table = ins[1];
      const rows = rowsOf(table);
      if (table === "zone_blocklist") {
        const [zoneId, name, reason, blockedAt, blockedBy] = args as [string, string, string, string, string];
        const existing = rows.find((r) => r.zone_id === zoneId);
        if (existing) Object.assign(existing, { name, reason, blocked_at: blockedAt, blocked_by: blockedBy });
        else rows.push({ zone_id: zoneId, name, reason, blocked_at: blockedAt, blocked_by: blockedBy });
      } else {
        rows.push({ _args: args });
      }
      return { results: [], changes: 1 };
    }
    if (sel) {
      const table = sel[1];
      const rows = rowsOf(table);
      const pk = table === "zones" || table === "zone_blocklist" && /WHERE id = \?/.test(sql) ? "id" : "zone_id";
      let out = rows;
      if (table === "zone_blocklist") out = rows.filter((r) => r.zone_id === (args[0] as string));
      else if (table === "zones" && /WHERE id = \?/.test(sql)) out = rows.filter((r) => r.id === (args[0] as string));
      else if (/WHERE zone_id = \?/.test(sql)) out = rows.filter((r) => r.zone_id === (args[0] as string));
      if (/LIMIT 1/.test(sql)) out = out.slice(0, 1);
      return { results: out, changes: 0 };
    }
    return { results: [], changes: 0 };
  }

  return {
    prepare(sql: string) {
      return {
        bind(...args: unknown[]) {
          return {
            async run() { const r = exec(sql, args); return { meta: { changes: r.changes } }; },
            async all() { return { results: exec(sql, args).results }; },
            async first() { return exec(sql, args).results[0] ?? null; },
          };
        },
        async run() { const r = exec(sql, []); return { meta: { changes: r.changes } }; },
        async all() { return { results: exec(sql, []).results }; },
        async first() { return exec(sql, []).results[0] ?? null; },
      };
    },
    async batch(stmts: { run: () => Promise<{ meta: { changes: number } }> }[]) {
      return Promise.all(stmts.map((s) => s.run()));
    },
  } as any;
}

const who: Principal = { email: "ana@empresa.com", sessionStart: Date.now(), role: "analyst", zoneNames: null, groups: [] };

function env(db: ReturnType<typeof fakeDb>) {
  return { DB: db } as any;
}

describe("purgeZoneStep", () => {
  it("apaga eventos, dados ligados e marca a zona na blocklist", async () => {
    const db = fakeDb({
      zones: [{ id: "zid1", name: "exemplo.com", status: "active" }],
      security_events: [{ rowid: 1, zone_id: "zid1" }, { rowid: 2, zone_id: "zid1" }, { rowid: 3, zone_id: "outra" }],
      dns_records: [{ zone_id: "zid1" }, { zone_id: "outra" }],
      incidents: [{ id: 10, zone_id: "zid1" }],
      incident_activity: [{ incident_id: 10 }],
      report_files: [],
    });
    const r = await purgeZoneStep(env(db), who, "zid1");
    expect(r.done).toBe(true);
    expect(r.removed).toBe(2);

    const zones = await db.prepare("SELECT id FROM zones WHERE id = ?").bind("zid1").all();
    expect(zones.results).toHaveLength(0);
    const dns = await db.prepare("SELECT zone_id FROM dns_records WHERE zone_id = ?").bind("zid1").all();
    expect(dns.results).toHaveLength(0);
    const dnsOther = await db.prepare("SELECT zone_id FROM dns_records WHERE zone_id = ?").bind("outra").all();
    expect(dnsOther.results).toHaveLength(1);
    const inc = await db.prepare("SELECT id FROM incidents WHERE zone_id = ?").bind("zid1").all();
    expect(inc.results).toHaveLength(0);
    const blocked = await db.prepare("SELECT * FROM zone_blocklist WHERE zone_id = ?").bind("zid1").first<{ name: string }>();
    expect(blocked?.name).toBe("exemplo.com");
  });

  it("recusa remover uma zona importada (tem fluxo próprio)", async () => {
    const db = fakeDb({ zones: [{ id: "zid2", name: "csv.com", status: "imported" }] });
    await expect(purgeZoneStep(env(db), who, "zid2")).rejects.toThrow(/importada/);
  });

  it("continua funcionando por id mesmo sem linha em zones (dado órfão)", async () => {
    const db = fakeDb({ security_events: [{ rowid: 1, zone_id: "zid3" }] });
    const r = await purgeZoneStep(env(db), who, "zid3");
    expect(r.done).toBe(true);
    expect(r.removed).toBe(1);
  });
});

describe("unblockZone", () => {
  it("remove a zona da blocklist", async () => {
    const db = fakeDb({ zone_blocklist: [{ zone_id: "zid1", name: "exemplo.com" }] });
    const r = await unblockZone(env(db), who, "zid1");
    expect(r.ok).toBe(true);
    const row = await db.prepare("SELECT * FROM zone_blocklist WHERE zone_id = ?").bind("zid1").first();
    expect(row).toBeNull();
  });

  it("dá erro 404 se a zona não estiver na blocklist", async () => {
    const db = fakeDb({});
    await expect(unblockZone(env(db), who, "zid-x")).rejects.toMatchObject({ status: 404 });
  });
});
