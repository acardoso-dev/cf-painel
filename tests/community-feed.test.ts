import { describe, expect, it } from "vitest";
import { buildCidrIndex, findCidr, parseSpamhausAsn, parseSpamhausDrop, parseThreatFoxIps } from "../src/community-feed";

describe("parseSpamhausDrop", () => {
  it("lê o NDJSON real da DROP e ignora linhas sem cidr", () => {
    const text = [
      '{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}',
      '{"cidr":"2.26.75.0/24","sblid":"SBL698389","rir":"ripencc"}',
      '{"cidr":"81.199.26.0/24","sblid":"SBL701560","rir":null}',
      "", // linha em branco
      '{"type":"metadata","timestamp":1,"records":3}', // linha de metadados, sem cidr
    ].join("\n");
    const rows = parseSpamhausDrop(text);
    expect(rows).toHaveLength(3);
    expect(rows[0]).toEqual({ cidr: "1.10.16.0/20", sblid: "SBL256894", rir: "apnic" });
    expect(rows[2].rir).toBeNull();
  });

  it("ignora linha corrompida/parcial sem derrubar o parse", () => {
    const text = '{"cidr":"1.2.3.0/24","sblid":"SBL1","rir":"arin"}\n{"cidr":"trunc';
    expect(parseSpamhausDrop(text)).toHaveLength(1);
  });
});

describe("parseSpamhausAsn", () => {
  it("lê o NDJSON real da ASN-DROP e pula a linha de metadados final", () => {
    const text = [
      '{"asn":245,"rir":"arin","domain":"planningresearchcorp.com","cc":"US","asname":"PRC-AS"}',
      '{"asn":2601,"rir":"ripencc","domain":"pitline.net","cc":"UA","asname":"RADIOLINK-AS"}',
      '{"type":"metadata","timestamp":1796101004,"size":42841,"records":480,"copyright":"(c) 2026 The Spamhaus Project SLU","terms":"https://www.spamhaus.org/drop/terms/"}',
    ].join("\n");
    const rows = parseSpamhausAsn(text);
    expect(rows).toHaveLength(2);
    expect(rows[1]).toEqual({ asn: 2601, rir: "ripencc", domain: "pitline.net", cc: "UA", asname: "RADIOLINK-AS" });
  });
});

describe("parseThreatFoxIps", () => {
  it("filtra só ip:port, respeita o piso de confiança e extrai o IP (v4 e v6)", () => {
    const data = [
      { ioc: "192.0.2.10:443", ioc_type: "ip:port", malware_printable: "Cobalt Strike", threat_type: "botnet_cc", confidence_level: 75 },
      { ioc: "example-c2.com", ioc_type: "domain", malware_printable: "Dridex", threat_type: "botnet_cc", confidence_level: 50 },
      { ioc: "198.51.100.5:8080", ioc_type: "ip:port", malware_printable: "Baixa confiança", threat_type: "botnet_cc", confidence_level: 10 },
      { ioc: "[2001:db8::1]:443", ioc_type: "ip:port", malware_printable: "IPv6 C2", threat_type: "botnet_cc", confidence_level: 90 },
    ];
    const out = parseThreatFoxIps(data);
    expect(out).toHaveLength(2);
    expect(out[0]).toEqual({ ip: "192.0.2.10", malware: "Cobalt Strike", threatType: "botnet_cc", confidence: 75 });
    expect(out[1]).toEqual({ ip: "2001:db8::1", malware: "IPv6 C2", threatType: "botnet_cc", confidence: 90 });
  });
});

describe("buildCidrIndex + findCidr", () => {
  it("acha um IP dentro de uma faixa e não acha fora dela", () => {
    const idx = buildCidrIndex([
      { cidr: "203.0.113.0/24", note: "bloco A" },
      { cidr: "198.51.100.128/25", note: "bloco B" },
    ]);
    expect(findCidr(idx, ip4Num("203.0.113.42"))).toEqual({ note: "bloco A" });
    expect(findCidr(idx, ip4Num("198.51.100.200"))).toEqual({ note: "bloco B" });
    expect(findCidr(idx, ip4Num("198.51.100.100"))).toBeNull(); // antes do /25 (.128-.255)
    expect(findCidr(idx, ip4Num("8.8.8.8"))).toBeNull();
  });

  it("trata /32 (host único) e ignora IPv6/entradas malformadas", () => {
    const idx = buildCidrIndex([
      { cidr: "1.2.3.4/32", note: "host único" },
      { cidr: "2001:db8::/32", note: "ipv6 ignorado" },
      { cidr: "não-é-um-cidr", note: "lixo ignorado" },
    ]);
    expect(idx).toHaveLength(1);
    expect(findCidr(idx, ip4Num("1.2.3.4"))).toEqual({ note: "host único" });
    expect(findCidr(idx, ip4Num("1.2.3.5"))).toBeNull();
  });

  it("ordena por início da faixa e acha a faixa certa entre várias", () => {
    const idx = buildCidrIndex([
      { cidr: "10.0.5.0/24", note: "terceira" },
      { cidr: "10.0.1.0/24", note: "primeira" },
      { cidr: "10.0.3.0/24", note: "segunda" },
    ]);
    expect(findCidr(idx, ip4Num("10.0.1.5"))).toEqual({ note: "primeira" });
    expect(findCidr(idx, ip4Num("10.0.3.5"))).toEqual({ note: "segunda" });
    expect(findCidr(idx, ip4Num("10.0.5.5"))).toEqual({ note: "terceira" });
    expect(findCidr(idx, ip4Num("10.0.4.5"))).toBeNull(); // entre a segunda e a terceira faixa
  });
});

function ip4Num(s: string): number {
  const [a, b, c, d] = s.split(".").map(Number);
  return ((a << 24) >>> 0) + (b << 16) + (c << 8) + d;
}
