import { describe, expect, it } from "vitest";
import { parseSpamhausAsn, parseSpamhausDrop, parseThreatFoxIps } from "../src/community-feed";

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
