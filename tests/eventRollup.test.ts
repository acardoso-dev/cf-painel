import { describe, expect, it } from "vitest";
import { aggregateEvents, dayKey, dayRange, mergeRollup, readRollupRange, writeRollup, type RollupEvent, type RollupRow } from "../src/eventRollup";
import type { Env } from "../src/env";

function fakeR2() {
  const store = new Map<string, string>();
  const bucket = {
    async get(key: string) {
      if (!store.has(key)) return null;
      const text = store.get(key)!;
      return { text: async () => text };
    },
    async put(key: string, value: string) { store.set(key, value); },
  };
  return { store, bucket: bucket as unknown as R2Bucket };
}

const ev = (over: Partial<RollupEvent> = {}): RollupEvent => ({
  datetime: "2026-12-03T10:00:00Z", ip: "203.0.113.1", asn: "64500", asnDesc: "Exemplo LTDA", country: "BR",
  action: "block", source: "waf", ruleId: "r1", ruleDesc: "Regra 1", host: "exemplo.com", path: "/wp-login.php",
  blocked: true, suspicious: true, ...over,
});

describe("dayKey / dayRange", () => {
  it("extrai o dia UTC (YYYY-MM-DD) de um datetime ISO", () => {
    expect(dayKey("2026-12-03T23:59:59.000Z")).toBe("2026-12-03");
  });
  it("lista os dias entre from e to, inclusive, mesmo atravessando a virada", () => {
    const from = Date.parse("2026-12-03T23:00:00Z");
    const to = Date.parse("2026-12-04T01:00:00Z");
    expect(dayRange(from, to)).toEqual(["2026-12-03", "2026-12-04"]);
  });
  it("janela dentro do mesmo dia devolve um único dia", () => {
    const from = Date.parse("2026-12-03T01:00:00Z");
    const to = Date.parse("2026-12-03T20:00:00Z");
    expect(dayRange(from, to)).toEqual(["2026-12-03"]);
  });
});

describe("aggregateEvents", () => {
  it("agrupa por dia e pela mesma chave do grafo (ip, asn, ação, fonte, regra, host, path), somando n/blocked/suspicious", () => {
    const events = [
      ev(), ev(), // dois eventos idênticos no mesmo dia → uma linha com n=2
      ev({ action: "challenge", blocked: false }), // ação diferente → linha separada
      ev({ datetime: "2026-12-04T00:30:00Z" }), // dia seguinte → bucket separado
    ];
    const byDay = aggregateEvents(events);
    expect([...byDay.keys()].sort()).toEqual(["2026-12-03", "2026-12-04"]);
    const day1 = byDay.get("2026-12-03")!;
    expect(day1).toHaveLength(2);
    const blocked = day1.find((r) => r.action === "block")!;
    expect(blocked.n).toBe(2);
    expect(blocked.blocked).toBe(2);
    expect(blocked.suspicious).toBe(2);
    const challenge = day1.find((r) => r.action === "challenge")!;
    expect(challenge.n).toBe(1);
    expect(challenge.blocked).toBe(0);
    expect(byDay.get("2026-12-04")).toHaveLength(1);
  });

  it("normaliza o path (sem query string) igual ao graphReport", () => {
    const byDay = aggregateEvents([ev({ path: "/busca?q=teste&x=1" }), ev({ path: "/busca?q=outra" })]);
    const rows = byDay.get("2026-12-03")!;
    expect(rows).toHaveLength(1); // mesmo path normalizado agrupa junto
    expect(rows[0].path).toBe("/busca");
  });

  it("ignora eventos sem IP (não dá pra formar a cadeia ASN→IP→Evento→Alvo)", () => {
    const byDay = aggregateEvents([ev({ ip: "" })]);
    expect(byDay.size).toBe(0);
  });

  it("preenche asnDesc/country/ruleDesc a partir do primeiro evento que os tiver", () => {
    const byDay = aggregateEvents([ev({ asnDesc: null, country: null }), ev({ asnDesc: "Exemplo LTDA", country: "BR" })]);
    const row = byDay.get("2026-12-03")![0];
    expect(row.asnDesc).toBe("Exemplo LTDA");
    expect(row.country).toBe("BR");
  });
});

describe("mergeRollup", () => {
  it("soma n/blocked/suspicious por chave entre o que já tinha e o novo", () => {
    const existing: RollupRow[] = [{ ip: "203.0.113.1", asn: "64500", asnDesc: null, country: null, action: "block", source: "waf", ruleId: "r1", ruleDesc: null, host: "exemplo.com", path: "/wp-login.php", n: 3, blocked: 3, suspicious: 1 }];
    const incoming = aggregateEvents([ev()]).get("2026-12-03")!;
    const merged = mergeRollup(existing, incoming);
    expect(merged).toHaveLength(1);
    expect(merged[0].n).toBe(4);
    expect(merged[0].blocked).toBe(4);
    expect(merged[0].suspicious).toBe(2);
  });

  it("corta pro teto mantendo as combinações mais frequentes quando passa do limite", () => {
    const many: RollupRow[] = Array.from({ length: 7000 }, (_, i) => ({
      ip: `198.51.100.${i % 255}.${i}`, asn: "64500", asnDesc: null, country: null, action: "block", source: "waf",
      ruleId: `r${i}`, ruleDesc: null, host: "exemplo.com", path: `/p${i}`, n: 1, blocked: 1, suspicious: 0,
    }));
    const hot: RollupRow = { ip: "203.0.113.1", asn: "64500", asnDesc: null, country: null, action: "block", source: "waf", ruleId: "rhot", ruleDesc: null, host: "exemplo.com", path: "/hot", n: 99999, blocked: 99999, suspicious: 0 };
    const merged = mergeRollup([], [...many, hot]);
    expect(merged.length).toBeLessThan(7001); // foi cortado
    expect(merged.find((r) => r.ruleId === "rhot")?.n).toBe(99999); // a mais frequente sobrevive ao corte
  });
});

describe("writeRollup + readRollupRange (R2 falso)", () => {
  it("grava, mescla entre ciclos e lê de volta somado", async () => {
    const { bucket } = fakeR2();
    const env = { REPORTS: bucket } as unknown as Env;
    await writeRollup(env, "zone1", aggregateEvents([ev()]));
    await writeRollup(env, "zone1", aggregateEvents([ev()])); // segundo ciclo, mesmo dia: deve somar, não sobrescrever
    const rows = await readRollupRange(env, "zone1", Date.parse("2026-12-03T00:00:00Z"), Date.parse("2026-12-03T23:00:00Z"));
    expect(rows).not.toBeNull();
    expect(rows![0].n).toBe(2);
  });

  it("retorna null (cai pro SQL) se faltar QUALQUER dia do intervalo", async () => {
    const { bucket } = fakeR2();
    const env = { REPORTS: bucket } as unknown as Env;
    await writeRollup(env, "zone1", aggregateEvents([ev({ datetime: "2026-12-03T10:00:00Z" })]));
    // pede 03 e 04, mas só o 03 tem rollup gravado
    const rows = await readRollupRange(env, "zone1", Date.parse("2026-12-03T00:00:00Z"), Date.parse("2026-12-04T23:00:00Z"));
    expect(rows).toBeNull();
  });

  it("retorna null quando o R2 (REPORTS) não está configurado", async () => {
    const env = {} as Env;
    const rows = await readRollupRange(env, "zone1", Date.parse("2026-12-03T00:00:00Z"), Date.parse("2026-12-03T23:00:00Z"));
    expect(rows).toBeNull();
  });

  it("janela maior que o teto de dias não tenta ler do rollup", async () => {
    const { bucket } = fakeR2();
    const env = { REPORTS: bucket } as unknown as Env;
    const rows = await readRollupRange(env, "zone1", Date.parse("2026-01-01T00:00:00Z"), Date.parse("2026-12-03T00:00:00Z"));
    expect(rows).toBeNull();
  });
});
