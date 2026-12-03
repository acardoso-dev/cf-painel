import { describe, expect, it } from "vitest";
import { purgeLegacyFeedIocs } from "../src/community-feed";
import type { Env } from "../src/env";

// D1 falso, só para as três SQLs que purgeLegacyFeedIocs usa: SELECT id FROM iocs WHERE source IN (...),
// DELETE FROM ioc_hits WHERE ioc_id IN (...) e DELETE FROM iocs WHERE id IN (...). Reproduz exatamente a
// contagem de "?" vs. args que o D1 real exige, pra pegar qualquer descompasso de parâmetros.
function fakeDb(iocs: { id: number; source: string }[], iocHits: { ioc_id: number }[]) {
  const state = { iocs: [...iocs], iocHits: [...iocHits] };
  const countQs = (sql: string) => (sql.match(/\?/g) ?? []).length;

  function prepare(sql: string) {
    return {
      bind(...args: unknown[]) {
        const expected = countQs(sql);
        if (args.length !== expected) throw new Error(`descompasso de parâmetros: sql pede ${expected}, recebeu ${args.length} (sql="${sql}")`);
        return {
          async all<T>() {
            if (/^SELECT id FROM iocs WHERE source IN/.test(sql)) {
              const sources = new Set(args as string[]);
              return { results: state.iocs.filter((r) => sources.has(r.source)) as unknown as T[] };
            }
            throw new Error(`SELECT não esperado no fake: ${sql}`);
          },
          async run() {
            if (/^DELETE FROM ioc_hits WHERE ioc_id IN/.test(sql)) {
              const ids = new Set(args as number[]);
              const before = state.iocHits.length;
              state.iocHits = state.iocHits.filter((r) => !ids.has(r.ioc_id));
              return { success: true, meta: { changes: before - state.iocHits.length } };
            }
            if (/^DELETE FROM iocs WHERE id IN/.test(sql)) {
              const ids = new Set(args as number[]);
              const before = state.iocs.length;
              state.iocs = state.iocs.filter((r) => !ids.has(r.id));
              return { success: true, meta: { changes: before - state.iocs.length } };
            }
            throw new Error(`DELETE não esperado no fake: ${sql}`);
          },
        };
      },
    };
  }

  return {
    state,
    DB: {
      prepare,
      async batch(stmts: { run: () => Promise<unknown> }[]) {
        const out = [];
        for (const s of stmts) out.push(await s.run());
        return out;
      },
    } as unknown as Env["DB"],
  };
}

describe("purgeLegacyFeedIocs", () => {
  it("remove só os IOCs de feed (spamhaus-drop/asn, threatfox), preserva os manuais/csv/stix", async () => {
    const { DB, state } = fakeDb(
      [
        { id: 1, source: "spamhaus-drop" },
        { id: 2, source: "spamhaus-asn" },
        { id: 3, source: "manual" },
        { id: 4, source: "csv" },
        { id: 5, source: "threatfox" },
      ],
      [{ ioc_id: 1 }, { ioc_id: 3 }],
    );
    await purgeLegacyFeedIocs({ DB } as Env);
    expect(state.iocs.map((r) => r.id).sort()).toEqual([3, 4]);
    expect(state.iocHits.map((r) => r.ioc_id)).toEqual([3]); // só o hit do IOC manual (id 3) sobrevive
  });

  it("não quebra sem nenhum IOC de feed (no-op)", async () => {
    const { DB, state } = fakeDb([{ id: 10, source: "manual" }], []);
    await purgeLegacyFeedIocs({ DB } as Env);
    expect(state.iocs).toHaveLength(1);
  });

  it("fatia em lotes de 400 sem descompasso de parâmetros (2330 ids, como o Spamhaus DROP+ASN real)", async () => {
    const iocs = Array.from({ length: 2330 }, (_, i) => ({ id: i + 1, source: i < 1848 ? "spamhaus-drop" : "spamhaus-asn" }));
    const { DB, state } = fakeDb(iocs, []);
    await purgeLegacyFeedIocs({ DB } as Env);
    expect(state.iocs).toHaveLength(0);
  });
});
