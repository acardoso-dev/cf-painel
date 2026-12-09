// Ação em lote de incidentes: o plano Free permite 50 subrequests por requisição.
// O lote precisa caber nesse orçamento qualquer que seja o número de incidentes (até 100).

import { describe, expect, it } from "vitest";
import { updateIncidentsBulk } from "../src/incidents";

/** D1 falso: conta as chamadas que viram subrequest (first, all, run, batch). */
function fakeEnv(rows: any[]) {
  const calls = { n: 0, batched: 0 };
  const stmt = (sql: string): any => ({
    sql,
    bind: () => stmt(sql),
    first: async () => { calls.n++; return null; },
    all: async () => { calls.n++; return { results: rows }; },
    run: async () => { calls.n++; return {}; },
  });
  const DB = { prepare: stmt, batch: async (s: unknown[]) => { calls.n++; calls.batched += s.length; return []; } };
  return { env: { DB } as any, calls };
}

const incs = (n: number, zone = "z1") =>
  Array.from({ length: n }, (_, i) => ({ id: i + 1, zone_id: zone, status: "new", classification: null, assigned_to: null }));

describe("updateIncidentsBulk", () => {
  it("altera 56 incidentes com 2 chamadas ao D1", async () => {
    const { env, calls } = fakeEnv(incs(56));
    const r = await updateIncidentsBulk(env, incs(56).map((x) => x.id), "ana@empresa.com", { status: "active" }, () => true);
    expect(r).toMatchObject({ ok: true, changed: 56, denied: [], total: 56, evidencePending: 0 });
    expect(calls.n).toBe(2);
    expect(calls.batched).toBe(112); // UPDATE + atividade por incidente
  });

  it("nega incidentes de zonas fora do acesso e ignora os sem mudança", async () => {
    const rows = [...incs(2), { id: 3, zone_id: "z2", status: "new" }, { id: 4, zone_id: "z1", status: "active" }];
    const { env } = fakeEnv(rows);
    const r = await updateIncidentsBulk(env, [1, 2, 3, 4, 99], "ana@empresa.com", { status: "active" }, (z) => z === "z1");
    expect(r).toMatchObject({ changed: 2, denied: [3, 99], total: 5 });
  });

  it("recusa status inválido sem gravar", async () => {
    const { env, calls } = fakeEnv(incs(3));
    const r = await updateIncidentsBulk(env, [1, 2, 3], "ana@empresa.com", { status: "xyz" }, () => true);
    expect(r).toEqual({ error: expect.any(String) });
    expect(calls.n).toBe(1);
  });
});
