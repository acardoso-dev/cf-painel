// Recursos de planos superiores (Business / Enterprise / Bot Management), ativados por zona.
import { Badge, Banner, Button, Grid, LayerCard, Text } from "@cloudflare/kumo";
import { ArrowsClockwiseIcon, CrownIcon, LockSimpleIcon } from "@phosphor-icons/react";
import { useState } from "react";
import { api, fmtDt, fmtN, qs, markFresh } from "./lib";
import { BarList, DataTable, ErrorBanner, Loading, Mono, Section, useApi } from "./ui";
import { tr, tx } from "./i18n";

interface Cap { id: string; label: string; field: string; requires: string; available: boolean; reason?: string }
interface Sec<T> { ok: boolean; data?: T; error?: string; skipped?: string }
interface KN { key: string; n: number }
interface AdvData {
  window: { requestedHours: number; effectiveHours: number };
  capabilities: { checkedAt: string; items: Cap[] };
  sections: {
    attackHist: Sec<KN[]>; attackGap: Sec<{ host: string; path: string; status: number; n: number }[]>;
    sqli: Sec<KN[]>; xss: Sec<KN[]>; rce: Sec<KN[]>; botHist: Sec<KN[]>; botHosts: Sec<KN[]>;
    botSrc: Sec<KN[]>; verified: Sec<KN[]>; ja4: Sec<KN[]>; ja3: Sec<KN[]>; leaked: Sec<KN[]>; ipClass: Sec<KN[]>;
  };
}

function Locked({ title, s }: { title: string; s: Sec<unknown> }) {
  return (
    <LayerCard className="h-full">
      <LayerCard.Secondary className="flex items-center gap-2"><LockSimpleIcon /> {title}</LayerCard.Secondary>
      <LayerCard.Primary>
        <Text variant="secondary" size="sm">{s.skipped ? tr("Requer: {0}", [tx(s.skipped)]) : tr("Indisponível")}</Text>
        {s.error && <div className="mt-1 font-mono text-[11px] text-kumo-subtle">{s.error}</div>}
      </LayerCard.Primary>
    </LayerCard>
  );
}

function List({ title, s, mono }: { title: string; s: Sec<KN[]>; mono?: boolean }) {
  if (!s.ok) return <Locked title={title} s={s} />;
  return <BarList title={title} rows={(s.data || []).map((r) => ({ ...r, key: String(r.key ?? "—") }))} label={mono ? (r) => <Mono>{r.key}</Mono> : undefined} />;
}

export function Advanced({ zoneId, hours, plan }: { zoneId: string; hours: number; plan: string | null }) {
  const [reload, setReload] = useState(0);
  const { data, error, loading } = useApi(() => api<AdvData>(`/api/zones/${zoneId}/advanced${qs({ hours })}`), [zoneId, hours, reload]);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;
  const s = data.sections;
  const avail = data.capabilities.items.filter((c) => c.available).length;

  return (
    <div className="flex flex-col gap-4">
      <Banner
        variant={avail ? "default" : "secondary"}
        icon={<CrownIcon weight="fill" />}
        title={avail ? tr("{0} de {1} recursos avançados ativos nesta zona", [avail, data.capabilities.items.length]) : tr("Nenhum recurso avançado disponível no plano {0}", [plan || "atual"])}
        description={tr("Esta aba se ativa sozinha: o painel testa, por zona, cada recurso de plano superior (Attack Score, Bot Management, JA3/JA4, credenciais vazadas). Quando a zona tiver o recurso contratado — por exemplo, as zonas corporativas em Enterprise —, a seção correspondente passa a mostrar dados, sem mudar nada no código.")}
      />

      <Section
        title={tr("Recursos detectados nesta zona")}
        right={
          <div className="flex items-center gap-2">
            <Text variant="secondary" size="xs">{tr("verificado")} {fmtDt(data.capabilities.checkedAt)}</Text>
            <Button size="xs" variant="ghost" icon={<ArrowsClockwiseIcon />} onClick={() => { markFresh(5000); setReload((r) => r + 1); }}>{tr("Verificar de novo")}</Button>
          </div>
        }
        flush
      >
        <DataTable rows={data.capabilities.items} cols={[
          { key: "label", label: tr("Recurso") },
          { key: "available", label: tr("Situação"), render: (c) => c.available ? <Badge variant="success" appearance="dot">{tr("Disponível")}</Badge> : <Badge variant="neutral" appearance="dot">{tr("Não contratado")}</Badge> },
          { key: "requires", label: tr("Requisito"), className: "max-w-80 whitespace-normal" },
          { key: "field", label: tr("Campo (GraphQL)"), render: (c) => <Mono>{c.field}</Mono> },
        ]} />
      </Section>

      <Text variant="secondary" size="sm">{tr("Janela consultada:")} {data.window.effectiveHours} {tr("h (limitada pelo dataset do plano).")}</Text>

      <Grid variant="2up" gap="sm">
        <List title={tr("WAF Attack Score — distribuição")} s={s.attackHist} />
        {s.attackGap.ok ? (
          <Section title={tr("Lacuna de cobertura: score de ataque (≤ 20) respondido com sucesso")} flush>
            <DataTable rows={s.attackGap.data || []} empty={tr("Nenhuma requisição de ataque passou.")} cols={[
              { key: "host", label: tr("Host") },
              { key: "path", label: tr("Path"), className: "max-w-72 truncate", render: (r) => <Mono>{r.path}</Mono> },
              { key: "status", label: tr("Status"), num: true },
              { key: "n", label: tr("Requisições"), num: true, render: (r) => fmtN(r.n) },
            ]} />
          </Section>
        ) : <Locked title={tr("Lacuna de cobertura do Attack Score")} s={s.attackGap} />}
      </Grid>

      <Grid variant="3up" gap="sm">
        <List title={tr("SQLi Attack Score")} s={s.sqli} />
        <List title={tr("XSS Attack Score")} s={s.xss} />
        <List title={tr("RCE Attack Score")} s={s.rce} />
      </Grid>

      <Grid variant="2up" gap="sm">
        <List title={tr("Bot Score — distribuição")} s={s.botHist} />
        <List title={tr("Hosts com mais tráfego automatizado (score ≤ 29)")} s={s.botHosts} />
        <List title={tr("Origem da detecção de bot")} s={s.botSrc} />
        <List title={tr("Bots verificados por categoria")} s={s.verified} />
        <List title={tr("Top fingerprints JA4")} s={s.ja4} mono />
        <List title={tr("Top fingerprints JA3")} s={s.ja3} mono />
        <List title={tr("Verificação de credenciais vazadas")} s={s.leaked} />
        <List title={tr("Classe do IP de origem")} s={s.ipClass} />
      </Grid>
    </div>
  );
}
