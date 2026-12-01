// Tráfego e desempenho: uma tela só com três abas que antes eram itens separados do menu.
// Desempenho e origem (status, cache, 52x), Login e abuso (credential stuffing, picos) e Banda e volume (consumo por recurso e IP).

import { useState } from "react";
import { Tabs, Text } from "@cloudflare/kumo";
import { Traffic } from "./Traffic";
import { Noc } from "./Noc";
import { Volume } from "./Volume";
import { Turnstile } from "./DnsInsights";
import { tr } from "./i18n";

type Sub = "perf" | "login" | "volume" | "turnstile";
const KEY = "traffic-hub-tab";
const read = (): Sub => { try { const v = sessionStorage.getItem(KEY); return v === "login" || v === "volume" || v === "turnstile" ? v : "perf"; } catch { return "perf"; } };

export function TrafficHub({ zoneId, zoneName, hours, dark }: { zoneId: string; zoneName?: string; hours: number; dark: boolean }) {
  const [sub, setSub] = useState<Sub>(read);
  const pick = (v: string) => { const s = (v === "login" || v === "volume" || v === "turnstile" ? v : "perf") as Sub; setSub(s); try { sessionStorage.setItem(KEY, s); } catch { /* ok */ } };
  return (
    <div className="flex flex-col gap-4">
      <div>
        <Text variant="heading" size="lg" as="h1">{tr("Tráfego e desempenho")}</Text>
        <Text variant="secondary" size="sm">{tr("Como o site está sendo usado: saúde da origem, abuso em login e consumo de banda.")}</Text>
      </div>
      <div className="overflow-x-auto">
        <Tabs variant="underline" value={sub} onValueChange={pick}
          tabs={[{ value: "perf", label: tr("Desempenho e origem") }, { value: "login", label: tr("Login e abuso") }, { value: "volume", label: tr("Banda e volume") }, { value: "turnstile", label: "Turnstile" }]} />
      </div>
      {sub === "perf" && <Traffic zoneId={zoneId} hours={hours} dark={dark} />}
      {sub === "login" && <Noc zoneId={zoneId} zoneName={zoneName} />}
      {sub === "volume" && <Volume zoneId={zoneId} />}
      {sub === "turnstile" && <Turnstile zoneId={zoneId} />}
    </div>
  );
}
