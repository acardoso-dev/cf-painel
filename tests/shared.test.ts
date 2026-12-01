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

import { byteSpikes, flagVolume } from "../shared/volume";
describe("volumetria", () => {
  const MB = 1048576;
  it("marca IP que concentra a banda", () => {
    const f = flagVolume([{ key: "a", requests: 100, respBytes: 800 * MB, reqBytes: 0 }, { key: "b", requests: 100, respBytes: 100 * MB, reqBytes: 0 }], 1000 * MB);
    expect(f[0].flags).toContain("concentrado");
    expect(f[1].flags).not.toContain("concentrado");
  });
  it("marca envio grande por requisição", () => {
    const f = flagVolume([{ key: "u", requests: 10, respBytes: MB, reqBytes: 100 * MB }], 100 * MB);
    expect(f[0].flags).toContain("envio_grande");
  });
  it("ignora amostra muito pequena", () => {
    expect(flagVolume([{ key: "x", requests: 2, respBytes: 900 * MB, reqBytes: 0 }], 900 * MB)[0].flags).toEqual([]);
  });
  it("acha pico de banda por hora", () => {
    const s = Array.from({ length: 12 }, (_, i) => ({ t: `h${i}`, bytes: (i === 7 ? 900 : 100) * MB }));
    expect(byteSpikes(s).map((x) => x.t)).toEqual(["h7"]);
  });
  it("sem dados suficientes não acusa", () => expect(byteSpikes([{ t: "a", bytes: 1e12 }])).toEqual([]));
});

import { clampInt, csvEscape, htmlEscape, toCsv } from "../shared/util";
describe("util", () => {
  it("clampInt respeita limites e padrão", () => {
    expect(clampInt(null, 7, 1, 30)).toBe(7);
    expect(clampInt("", 7, 1, 30)).toBe(7);
    expect(clampInt("abc", 7, 1, 30)).toBe(7);
    expect(clampInt("99", 7, 1, 30)).toBe(30);
    expect(clampInt("0", 7, 1, 30)).toBe(1);
    expect(clampInt("5.9", 7, 1, 30)).toBe(5);
  });
  it("csvEscape protege contra fórmula e dobra aspas", () => {
    expect(csvEscape("=1+1")).toBe(`"'=1+1"`);
    expect(csvEscape('a"b')).toBe(`"a""b"`);
    expect(csvEscape(null)).toBe(`""`);
  });
  it("toCsv monta cabeçalho e linhas", () => {
    expect(toCsv(["a", "b"], [{ a: 1, b: "x" }])).toBe(`a,b\n"1","x"`);
  });
  it("htmlEscape inclui aspas", () => {
    expect(htmlEscape(`<a href="x">'&`)).toBe("&lt;a href=&quot;x&quot;&gt;&#39;&amp;");
  });
});

import { analyzeMailAuth } from "../shared/mailauth";
describe("analyzeMailAuth", () => {
  const T = (name: string, content: string) => ({ type: "TXT", name, content });
  it("domínio bem configurado", () => {
    const r = analyzeMailAuth([T("ex.com", '"v=spf1 include:_spf.google.com -all"'), T("_dmarc.ex.com", "v=DMARC1; p=reject; rua=mailto:r@ex.com"), T("g1._domainkey.ex.com", "v=DKIM1; k=rsa; p=abc")], "ex.com");
    expect(r.spf.level).toBe("ok"); expect(r.dmarc.level).toBe("ok"); expect(r.dkim.selectors).toEqual(["g1"]); expect(r.score).toBe(100);
  });
  it("SPF permissivo e DMARC none", () => {
    const r = analyzeMailAuth([T("ex.com", "v=spf1 +all"), T("_dmarc.ex.com", "v=DMARC1; p=none")], "ex.com");
    expect(r.spf.level).toBe("bad"); expect(r.dmarc.level).toBe("bad"); expect(r.dmarc.issues.join(" ")).toMatch(/rua/);
  });
  it("dois SPF são inválidos", () => {
    expect(analyzeMailAuth([T("ex.com", "v=spf1 -all"), T("ex.com", "v=spf1 ~all")], "ex.com").spf.level).toBe("bad");
  });
  it("sem registros", () => {
    const r = analyzeMailAuth([], "ex.com"); expect(r.spf.level).toBe("none"); expect(r.dmarc.level).toBe("none"); expect(r.score).toBe(0);
  });
  it("quarantine com pct<100 é aviso", () => {
    const r = analyzeMailAuth([T("_dmarc.ex.com", "v=DMARC1; p=quarantine; pct=50; rua=mailto:a@ex.com")], "ex.com");
    expect(r.dmarc.level).toBe("warn");
  });
});
