import { describe, expect, it } from "vitest";
import { parseThreatFoxIps } from "../src/community-feed";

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
