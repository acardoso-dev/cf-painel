import { Banner, Badge, Grid, Text } from "@cloudflare/kumo";
import { InfoIcon } from "@phosphor-icons/react";
import { api, fmtDt, fmtN, qs, type Filters } from "./lib";
import { FlowSection } from "./Flows";
import { DataTable, ErrorBanner, Heat, Loading, Mono, Section, pct, useApi } from "./ui";
import { tr } from "./i18n";

interface ActionsData {
  matrix: { source: string; total: number; block: number; challenge: number; log: number; pass: number; labyrinth: number; other: number }[];
  topRules: { rule_id: string; description: string | null; source: string; actions: string; events: number; ips: number; hosts: number; suspicious: number; first: string; last: string }[];
  passExceptions: { rule_id: string; description: string | null; source: string; actions: string; events: number; suspicious: number; suspicious_ips: number; ips: number; origin_2xx: number }[];
  logRules: { rule_id: string; description: string | null; source: string; events: number; suspicious: number; ips: number; hosts: number; origin_2xx: number }[];
  challenge: { host: string; issued: number; solved: number; failed: number; ips: number }[];
}

const ruleLabel = (r: { description: string | null; rule_id: string }) => (
  <div className="min-w-0">
    <div className="truncate">{r.description || <span className="text-kumo-subtle">{tr("(sem descrição)")}</span>}</div>
    <Mono className="text-kumo-subtle">{r.rule_id}</Mono>
  </div>
);

const actionList = (s: string) => (
  <div className="flex flex-wrap gap-1">{String(s || "").split(",").filter(Boolean).map((a) => <Badge key={a} variant="outline">{a}</Badge>)}</div>
);

function readChallenge(issued: number, solved: number) {
  if (!issued) return "—";
  const rate = solved / issued;
  if (rate < 0.05) return tr("Resolução baixa: tráfego majoritariamente automatizado (o desafio está barrando)");
  if (rate < 0.5) return tr("Resolução parcial: mistura de humanos e automação");
  return tr("Resolução alta: majoritariamente humanos — avaliar atrito/necessidade do desafio");
}

export function Actions({ zoneId, hours, dark, onFilter }: { zoneId: string; hours: number; dark: boolean; onFilter: (f: Filters) => void }) {
  const { data, error, loading } = useApi(() => api<ActionsData>(`/api/zones/${zoneId}/actions${qs({ hours })}`), [zoneId, hours]);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;

  const maxSusp = Math.max(1, ...data.passExceptions.map((r) => r.suspicious));
  const maxLogSusp = Math.max(1, ...data.logRules.map((r) => r.suspicious));

  return (
    <div className="flex flex-col gap-4">
      <Text variant="secondary" size="sm">
        <b>{tr("Produto")}</b> {tr("= mecanismo da Cloudflare que agiu (")}<Mono>firewallManaged</Mono>, <Mono>firewallCustom</Mono>, <Mono>botFight</Mono>,
        <Mono> ratelimit</Mono>, <Mono>bic</Mono>, <Mono>linkMaze</Mono>{tr("…). “Passou” agrupa")} <Mono>skip</Mono>/<Mono>allow</Mono>{tr("/bypass.")}
      </Text>

      <Section title={tr("Ações por produto")} flush>
        <DataTable
          rows={data.matrix}
          cols={[
            { key: "source", label: tr("Produto"), render: (r) => <button type="button" className="cursor-pointer hover:underline" onClick={() => onFilter({ source: r.source })}>{r.source}</button> },
            { key: "total", label: tr("Total"), num: true, render: (r) => fmtN(r.total) },
            { key: "block", label: tr("Bloqueio"), num: true, render: (r) => <Heat n={r.block} max={r.total} tone="danger" /> },
            { key: "challenge", label: tr("Desafio"), num: true, render: (r) => <Heat n={r.challenge} max={r.total} tone="warning" /> },
            { key: "log", label: tr("Log"), num: true, render: (r) => fmtN(r.log) },
            { key: "pass", label: tr("Passou (skip/allow)"), num: true, render: (r) => <Heat n={r.pass} max={r.total} tone="warning" /> },
            { key: "labyrinth", label: tr("AI Labyrinth"), num: true, render: (r) => fmtN(r.labyrinth) },
            { key: "other", label: tr("Outras"), num: true, render: (r) => fmtN(r.other) },
          ]}
        />
      </Section>

      <FlowSection zoneId={zoneId} hours={hours} dark={dark} kind="product" />

      <Section title={tr("Regras mais acionadas")} flush>
        <DataTable
          search
          rows={data.topRules}
          onRow={(r) => onFilter({ rule: r.rule_id })}
          cols={[
            { key: "description", label: tr("Regra"), className: "max-w-96", render: ruleLabel, text: (r) => `${r.description} ${r.rule_id}` },
            { key: "source", label: tr("Produto") },
            { key: "actions", label: tr("Ações"), render: (r) => actionList(r.actions) },
            { key: "events", label: tr("Acionamentos"), num: true, render: (r) => fmtN(r.events) },
            { key: "ips", label: tr("IPs"), num: true },
            { key: "hosts", label: tr("Hosts"), num: true },
            { key: "suspicious", label: tr("Com sinal de ataque"), num: true, render: (r) => <Heat n={r.suspicious} max={r.events} /> },
            { key: "last", label: tr("Último"), render: (r) => <span className="whitespace-nowrap">{fmtDt(r.last)}</span> },
          ]}
        />
      </Section>

      <Banner
        variant="default"
        icon={<InfoIcon weight="fill" />}
        title={tr("Tuning")}
        description={tr("As duas tabelas abaixo são as mais acionáveis para engenharia de detecção: regras em modo log que casam com tráfego suspeito (candidatas a promoção para bloqueio) e exceções (skip/allow) que deixaram passar requisições com sinal de ataque.")}
      />

      <Grid variant="2up" gap="sm">
        <Section title={tr("Regras em modo log: candidatas a promoção")} flush>
          <DataTable
            rows={data.logRules}
            empty={tr("Nenhuma regra em modo log no período.")}
            onRow={(r) => onFilter({ rule: r.rule_id })}
            cols={[
              { key: "description", label: tr("Regra"), className: "max-w-72", render: ruleLabel },
              { key: "events", label: tr("Eventos"), num: true, render: (r) => fmtN(r.events) },
              { key: "suspicious", label: tr("Suspeitos"), num: true, render: (r) => <Heat n={r.suspicious} max={maxLogSusp} /> },
              { key: "ips", label: tr("IPs"), num: true },
              { key: "origin_2xx", label: tr("Origem 2xx"), num: true, render: (r) => <Heat n={r.origin_2xx} max={r.events} /> },
            ]}
          />
        </Section>

        <Section title={tr("Exceções que deixaram passar sinal de ataque")} flush>
          <DataTable
            rows={data.passExceptions}
            empty={tr("Nenhuma exceção (skip/allow) registrada no período.")}
            onRow={(r) => onFilter({ rule: r.rule_id })}
            cols={[
              { key: "description", label: tr("Regra"), className: "max-w-72", render: ruleLabel },
              { key: "events", label: tr("Eventos"), num: true, render: (r) => fmtN(r.events) },
              { key: "suspicious", label: tr("Com sinal de ataque"), num: true, render: (r) => <Heat n={r.suspicious} max={maxSusp} /> },
              { key: "suspicious_ips", label: tr("IPs suspeitos"), num: true },
              { key: "origin_2xx", label: tr("Origem 2xx"), num: true, render: (r) => <Heat n={r.origin_2xx} max={r.events} /> },
            ]}
          />
        </Section>
      </Grid>

      <Section title={tr("Eficácia dos challenges por host")} flush>
        <DataTable
          rows={data.challenge}
          empty={tr("Nenhum desafio emitido no período.")}
          cols={[
            { key: "host", label: tr("Host") },
            { key: "issued", label: tr("Emitidos"), num: true, render: (r) => fmtN(r.issued) },
            { key: "solved", label: tr("Resolvidos"), num: true, render: (r) => fmtN(r.solved) },
            { key: "failed", label: tr("Falharam"), num: true, render: (r) => fmtN(r.failed) },
            { key: "rate", label: tr("Taxa de resolução"), num: true, render: (r) => pct(r.solved, r.issued) },
            { key: "ips", label: tr("IPs desafiados"), num: true },
            { key: "read", label: tr("Leitura"), className: "max-w-96 whitespace-normal", render: (r) => <Text variant="secondary" size="sm">{readChallenge(r.issued, r.solved)}</Text> },
          ]}
        />
      </Section>
    </div>
  );
}
