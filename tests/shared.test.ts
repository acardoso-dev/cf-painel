import { describe, expect, it } from "vitest";
import { parseCsv, parseTime, redactQuery } from "../shared/siemcsv";
import { baselineFlags, median } from "../shared/baseline";
import { classifyAsn, parseTorList } from "../shared/reputation";

describe("parseCsv", () => {
  it("lida com aspas, vírgulas e aspas duplas escapadas", () => {
    expect(parseCsv('a,b\n"x,1","y ""q"""\n')).toEqual([["a", "b"], ["x,1", 'y "q"']]);
  });
  it("ignora BOM", () => {
    expect(parseCsv("﻿a,b\n1,2")[0]).toEqual(["a", "b"]);
  });
  it("mantém quebra de linha dentro de campo entre aspas", () => {
    expect(parseCsv('a\n"l1\nl2"')[1][0]).toBe("l1\nl2");
  });
});

describe("parseTime", () => {
  it("converte ISO com Z", () => expect(parseTime("2026-01-02T03:04:05Z", 0)).toBe("2026-01-02T03:04:05Z"));
  it("aplica o deslocamento informado", () => expect(parseTime("2026-01-02 03:04:05", -180)).toBe("2026-01-02T06:04:05Z"));
  it("devolve null para vazio", () => expect(parseTime("  ", 0)).toBeNull());
});

describe("redactQuery", () => {
  it("não deixa vazar valores de parâmetros sensíveis", () => {
    const r = redactQuery("?token=abc123&page=2");
    expect(r).not.toContain("abc123");
  });
});

describe("median", () => {
  it("par e ímpar", () => { expect(median([3, 1, 2])).toBe(2); expect(median([1, 2, 3, 4])).toBe(2.5); });
});

describe("baselineFlags", () => {
  const now = Date.UTC(2026, 11, 1, 10, 30);
  const hourKey = (ms: number) => new Date(ms).toISOString().slice(0, 13);
  const endHour = Math.floor(now / 3600_000) * 3600_000;
  const rows = (cur: number) => {
    const out: { zone: string; hour: string; n: number }[] = [];
    for (let d = 1; d <= 14; d++) for (let h = 1; h <= 3; h++) out.push({ zone: "z", hour: hourKey(endHour - d * 86400_000 - h * 3600_000), n: 12 });
    for (let h = 1; h <= 3; h++) out.push({ zone: "z", hour: hourKey(endHour - h * 3600_000), n: cur });
    return out;
  };
  it("sinaliza pico muito acima do normal", () => {
    const f = baselineFlags(rows(55), now);
    expect(f).toHaveLength(1);
    expect(f[0].ratio).toBeGreaterThan(3);
  });
  it("não sinaliza volume normal", () => expect(baselineFlags(rows(12), now)).toHaveLength(0));
  it("exige amostras suficientes", () => expect(baselineFlags(rows(55).slice(-9), now)).toHaveLength(0));
});

describe("reputation", () => {
  it("classifica VPN antes de nuvem", () => expect(classifyAsn("NordVPN Cloud Hosting")).toBe("vpn"));
  it("classifica nuvem", () => expect(classifyAsn("AMAZON-02")).toBe("cloud"));
  it("ASN comum não é marcado", () => expect(classifyAsn("Vivo S.A.")).toBeNull());
  it("lista Tor ignora comentários", () => {
    const s = parseTorList("# x\n1.2.3.4\r\n\n5.6.7.8\n");
    expect([...s]).toEqual(["1.2.3.4", "5.6.7.8"]);
  });
});
