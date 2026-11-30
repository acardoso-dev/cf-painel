// Alvos encontrados: origens de ataque que acertaram caminhos reais do site (a origem respondeu 2xx).

import { Badge, Banner, Text } from "@cloudflare/kumo";
import { api, fmtDt, fmtN, qs } from "./lib";
import { DataTable, ErrorBanner, IpLink, Kpi, Loading, Mono, Section, useApi } from "./ui";
import { tr } from "./i18n";

interface IpRow { ip: string; country: string | null; asn: string | null; asn_desc: string | null; attempts: number; hits: number; paths: number; hosts: number; protected: number; rate: number; level: "Forte" | "Possível"; first_hit: string | null; last: string }
interface PathRow { host: string; path: string; hits: number; ips: number; first: string; last: string; methods: string | null }
interface HostRow { host: string; attempts: number; ips: number; hits: number; protected: number; misses: number }
interface Data { totals: { events: number; ips: number; ipsWithHit: number; strong: number; paths: number }; ips: IpRow[]; paths: PathRow[]; hosts: HostRow[] }

export function Targets({ zoneId, hours, onInvestigate }: { zoneId: string; hours: number; onInvestigate: (ip: string) => void }) {
  const { data, error, loading } = useApi(() => api<Data>(`/api/zones/${zoneId}/targets${qs({ hours })}`), [zoneId, hours]);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  const d = data!;
  return (
    <div className="flex flex-col gap-4">
      <div>
        <Text variant="heading" size="lg" as="h1">{tr("Alvos encontrados")}</Text>
        <Text variant="secondary" size="sm">{tr("Scan automatizado quase nunca acerta uma página que existe. Aqui aparecem as origens de ataque que acertaram caminhos reais (a origem respondeu 2xx), o que pode indicar que conhecem o site ou a infraestrutura.")}</Text>
      </div>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Kpi label={tr("Eventos analisados")} value={fmtN(d.totals.events)} sub={tr("{0} IPs", [fmtN(d.totals.ips)])} />
        <Kpi label={tr("IPs que acertaram")} value={fmtN(d.totals.ipsWithHit)} />
        <Kpi label={tr("Indício forte")} value={fmtN(d.totals.strong)} sub={tr("3+ caminhos específicos")} />
        <Kpi label={tr("Caminhos acertados")} value={fmtN(d.totals.paths)} />
      </div>
      <Banner variant="default" title={tr("Como ler")} description={tr("Considera só eventos de segurança já guardados (amostrados). Ignora caminhos de lista de scanner (.env, wp-login...) e páginas triviais (/, robots.txt). Se o WAF bloqueou antes de chegar à origem, não há como saber se o caminho existe. Origens do Inventário confiável ficam de fora.")} />
      <Section title={tr("Origens que acertaram caminhos do site")} flush>
        <DataTable<IpRow> rows={d.ips} search empty={tr("Nenhuma origem de ataque acertou caminhos específicos no período.")} cols={[
          { key: "ip", label: "IP", render: (r) => <IpLink ip={r.ip} onInvestigate={onInvestigate} /> },
          { key: "level", label: tr("Indício"), render: (r) => <Badge variant={r.level === "Forte" ? "red" : "orange"}>{tr(r.level)}</Badge> },
          { key: "paths", label: tr("Caminhos"), num: true, render: (r) => fmtN(r.paths) },
          { key: "hits", label: tr("Acertos"), num: true, render: (r) => fmtN(r.hits) },
          { key: "attempts", label: tr("Tentativas"), num: true, render: (r) => fmtN(r.attempts) },
          { key: "rate", label: tr("Taxa de acerto"), num: true, render: (r) => `${(r.rate * 100).toFixed(0)}%` },
          { key: "protected", label: tr("Protegidos (401/403)"), num: true, render: (r) => fmtN(r.protected) },
          { key: "country", label: tr("País / ASN"), render: (r) => [r.country, r.asn ? `AS${r.asn}` : null, r.asn_desc].filter(Boolean).join(" · ") },
          { key: "first_hit", label: tr("Primeiro acerto"), render: (r) => (r.first_hit ? fmtDt(r.first_hit) : "—") },
        ]} />
      </Section>
      <Section title={tr("Caminhos específicos acertados")} description={tr("Ordenados por quantos IPs diferentes chegaram neles.")} flush>
        <DataTable<PathRow> rows={d.paths} search empty={tr("Sem dados no período.")} cols={[
          { key: "host", label: "Host", render: (r) => <Mono>{r.host}</Mono> },
          { key: "path", label: tr("Caminho"), render: (r) => <Mono>{r.path}</Mono> },
          { key: "methods", label: tr("Métodos"), render: (r) => r.methods || "—" },
          { key: "ips", label: "IPs", num: true, render: (r) => fmtN(r.ips) },
          { key: "hits", label: tr("Acertos"), num: true, render: (r) => fmtN(r.hits) },
          { key: "last", label: tr("Último"), render: (r) => fmtDt(r.last) },
        ]} />
      </Section>
      <Section title={tr("Hosts e subdomínios tocados")} flush>
        <DataTable<HostRow> rows={d.hosts} search empty={tr("Sem dados no período.")} cols={[
          { key: "host", label: "Host", render: (r) => <Mono>{r.host}</Mono> },
          { key: "ips", label: "IPs", num: true, render: (r) => fmtN(r.ips) },
          { key: "attempts", label: tr("Tentativas"), num: true, render: (r) => fmtN(r.attempts) },
          { key: "hits", label: tr("Acertos"), num: true, render: (r) => fmtN(r.hits) },
          { key: "protected", label: tr("Protegidos (401/403)"), num: true, render: (r) => fmtN(r.protected) },
          { key: "misses", label: tr("Não existe (404/410)"), num: true, render: (r) => fmtN(r.misses) },
        ]} />
      </Section>
    </div>
  );
}
