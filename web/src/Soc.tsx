// Detecção e resposta: aviso de recurso ausente, IOCs, anomalias, cobertura do WAF, Page Shield, Access,
// MITRE, métricas de SOC, teste de fumaça, decodificador e simulação de impacto.

import { useState } from "react";
import { Badge, Banner, Button, Dialog, Input, Select, Text, useKumoToastManager } from "@cloudflare/kumo";
import { InfoIcon, LockKeyIcon } from "@phosphor-icons/react";
import { api, fmtDt, fmtN, markFresh } from "./lib";
import { DataTable, ErrorBanner, Kpi, Loading, Mono, Section, useAnalyst, useApi } from "./ui";
import { tr } from "./i18n";

export interface Unavail { available: false; reason: "plan" | "config"; message: string; hint?: string }
export const isUnavail = (d: unknown): d is Unavail => !!d && typeof d === "object" && (d as { available?: boolean }).available === false;

/** Aviso padrão quando o recurso não existe no plano/conta ou não está configurado. */
export function PlanNotice({ d }: { d: Unavail }) {
  return (
    <Banner variant="alert" icon={<LockKeyIcon weight="fill" />}
      title={d.reason === "plan" ? tr("Recurso ausente devido ao plano") : tr("Recurso ausente: configuração pendente")}
      description={[d.message, d.hint].filter(Boolean).join(" ")} />
  );
}

export const post = <T,>(path: string, body: unknown = {}) =>
  api<T>(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

/** Carrega um endpoint opcional e mostra o aviso de recurso ausente quando for o caso. */
function Optional<T>({ path, children }: { path: string; children: (d: T) => React.ReactNode }) {
  const { data, error, loading } = useApi(() => api<T | Unavail>(path), [path]);
  if (loading) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (isUnavail(data)) return <PlanNotice d={data} />;
  return <>{children(data as T)}</>;
}

// ------------------------------------------------------------------ decodificador
interface Decoded {
  chain: { steps: { method: string; output: string }[]; result: string };
  jwt: { header: unknown; payload: unknown; exp: string | null; expired: boolean | null; note?: string } | null;
  ua: { os: string | null; browser: string | null; tool: string | null; bot: boolean } | null;
  cidr: { network: string; broadcast: string; first: string; last: string; mask: string; size: number } | null;
}

export function DecodeResult({ d }: { d: Decoded }) {
  return (
    <div className="flex flex-col gap-2 text-sm">
      {d.chain.steps.length === 0 ? <Text variant="secondary" size="sm">{tr("Nada a decodificar (texto já em claro).")}</Text> : (
        <ol className="list-decimal pl-5">
          {d.chain.steps.map((s, i) => <li key={i}><Badge variant="neutral">{s.method}</Badge> <Mono>{s.output.slice(0, 600)}</Mono></li>)}
        </ol>
      )}
      {d.jwt && <div><Text size="sm" bold>JWT{d.jwt.expired ? ` (${tr("expirado")})` : ""}</Text><pre className="overflow-x-auto text-xs">{JSON.stringify({ header: d.jwt.header, payload: d.jwt.payload, exp: d.jwt.exp }, null, 2)}</pre>{d.jwt.note && <Badge variant="red">{d.jwt.note}</Badge>}</div>}
      {d.ua && (d.ua.os || d.ua.browser || d.ua.tool) && <Text size="sm">UA: {[d.ua.browser, d.ua.os, d.ua.tool && `${tr("ferramenta")}: ${d.ua.tool}`, d.ua.bot && "bot"].filter(Boolean).join(" · ")}</Text>}
      {d.cidr && <Text size="sm">CIDR: {d.cidr.network}–{d.cidr.broadcast} · {tr("útil")} {d.cidr.first}–{d.cidr.last} · {tr("máscara")} {d.cidr.mask} · {fmtN(d.cidr.size)} IPs</Text>}
    </div>
  );
}

/** Botão compacto usado no detalhe do evento: decodifica caminho, query e user-agent. */
export function DecodeInline({ parts }: { parts: [string, string | null | undefined][] }) {
  const [res, setRes] = useState<[string, Decoded][] | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async () => {
    setBusy(true);
    try {
      const list = parts.filter(([, v]) => v);
      setRes(await Promise.all(list.map(async ([k, v]) => [k, await post<Decoded>("/api/soc/decode", { input: v })] as [string, Decoded])));
    } finally { setBusy(false); }
  };
  return (
    <div className="flex flex-col gap-2">
      <div><Button size="sm" variant="secondary" loading={busy} onClick={run}>{tr("Decodificar payload")}</Button></div>
      {res?.map(([k, d]) => <div key={k}><Text size="sm" bold>{k}</Text><DecodeResult d={d} /></div>)}
    </div>
  );
}

function DecoderTool() {
  const [text, setText] = useState("");
  const [res, setRes] = useState<Decoded | null>(null);
  const [err, setErr] = useState("");
  const run = async () => { setErr(""); try { setRes(await post<Decoded>("/api/soc/decode", { input: text })); } catch (e) { setErr((e as Error).message); } };
  return (
    <Section title={tr("Decodificador de payload")} description={tr("URL, base64, hex, entidades HTML e \\u em cadeia; também JWT, user-agent e CIDR. Tudo é processado no Worker, sem enviar a terceiros.")}>
      <div className="flex flex-col gap-3">
        <Input label={tr("Texto")} value={text} onChange={(e) => setText(e.target.value)} placeholder="%253Cscript%253E…" />
        <div><Button variant="primary" onClick={run} disabled={!text}>{tr("Decodificar")}</Button></div>
        {err && <ErrorBanner message={err} />}
        {res && <DecodeResult d={res} />}
      </div>
    </Section>
  );
}

// ------------------------------------------------------------------ simulação de impacto
interface Sim { days: number; matched: number; ips: number; alreadyMitigated: number; newlyAffected: number; likelyFalsePositives: number; legitimateLooking: number;
  topIps: { k: string; n: number }[]; topHosts: { k: string; n: number }[]; benignPaths: { k: string; n: number }[]; verdict: string; note: string }

/** Simula uma regra sobre os eventos retidos; onResult avisa o pai para alargar o diálogo. */
export function SimulateInline({ zoneId, field, value, op = "in", onResult }: { zoneId: string; field: string; value: string; op?: string; onResult?: () => void }) {
  const [res, setRes] = useState<Sim | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const run = async () => {
    setBusy(true); setErr("");
    try { setRes(await post<Sim>("/api/soc/simulate", { zone_id: zoneId, conditions: [{ field, op, value: field === "asn" ? value.replace(/AS/gi, "") : value }] })); onResult?.(); }
    catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  };
  return (
    <div className="flex flex-col gap-2">
      <div><Button size="sm" variant="secondary" loading={busy} disabled={!value} onClick={run}>{tr("Simular impacto")}</Button></div>
      {err && <ErrorBanner message={err} />}
      {res && (
        <div className="rounded-lg border border-kumo-line p-3 text-sm">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <Kpi label={tr("Eventos (7 d)")} value={fmtN(res.matched)} /><Kpi label={tr("IPs")} value={fmtN(res.ips)} />
            <Kpi label={tr("Já mitigados")} value={fmtN(res.alreadyMitigated)} /><Kpi label={tr("Prováveis falsos positivos")} value={fmtN(res.likelyFalsePositives)} />
          </div>
          <div className="mt-2"><Badge variant={res.likelyFalsePositives > res.matched * 0.3 ? "orange" : "neutral"}>{res.verdict}</Badge></div>
          {res.benignPaths.length > 0 && <Text size="sm" variant="secondary">{tr("Caminhos sem sinal de ataque")}: {res.benignPaths.map((p) => `${p.k} (${p.n})`).join(", ")}</Text>}
          <Text size="xs" variant="secondary">{res.note}</Text>
        </div>
      )}
    </div>
  );
}

function SimulatorTool({ zoneId }: { zoneId: string }) {
  const [field, setField] = useState("ip");
  const [value, setValue] = useState("");
  return (
    <Section title={tr("Simulação de impacto")} description={tr("Veja o que uma condição pegaria nos eventos dos últimos 7 dias antes de criar a regra.")}>
      <div className="flex flex-col gap-3">
        <div className="grid grid-cols-2 gap-3">
          <Select label={tr("Campo")} value={field} onValueChange={(v) => setField(String(v))}
            items={{ ip: tr("IP ou faixa"), asn: "ASN", country: tr("País"), host: "Host", path: tr("Caminho (contém)"), user_agent: tr("User-Agent (contém)") }} />
          <Input label={tr("Valor(es)")} value={value} onChange={(e) => setValue(e.target.value)} placeholder="203.0.113.0/24, 198.51.100.7" />
        </div>
        <SimulateInline zoneId={zoneId} field={field} value={value} op={field === "path" || field === "user_agent" ? "contains" : "in"} />
      </div>
    </Section>
  );
}

// ------------------------------------------------------------------ IOCs
interface Ioc { id: number; type: string; value: string; note: string | null; source: string; created_at: string; created_by: string; hits: number; last_hit: string | null }
interface FeedStatus { synced: boolean; label: string; lastRun?: string; lastError?: string | null; fetched?: number; added?: number }
interface FeedsStatus { threatfox: FeedStatus; threatfoxConfigured: boolean; r2Configured: boolean }

const SOURCE_LABEL: Record<string, string> = { manual: tr("Manual"), csv: "CSV", stix: "STIX", threatfox: "ThreatFox" };

function FeedLine({ f }: { f: FeedStatus }) {
  if (!f.synced) return <div>{f.label}: {tr("ainda não sincronizado")}</div>;
  if (f.lastError) return <div>{f.label}: <span className="text-kumo-red-text">{tr("falhou em {0} — {1}", [fmtDt(f.lastRun), f.lastError])}</span></div>;
  return <div>{f.label}: {tr("{0} lidos, {1} novos na watchlist em {2}", [String(f.fetched ?? 0), String(f.added ?? 0), fmtDt(f.lastRun)])}</div>;
}

function Iocs() {
  const analyst = useAnalyst();
  const toast = useKumoToastManager();
  const [n, setN] = useState(0);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const { data, error, loading } = useApi(() => api<{ items: Ioc[]; feeds: FeedsStatus }>("/api/soc/iocs"), [n]);
  const act = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy(true);
    try { await fn(); markFresh(); toast.add({ title: ok }); setN((x) => x + 1); } catch (e) { toast.add({ title: tr("Falha"), description: (e as Error).message }); } finally { setBusy(false); }
  };
  const feeds = data?.feeds;
  return (
    <Section title={tr("Watchlist de IOCs")} description={tr("IP/CIDR, ASN, JA4, user-agent e caminho. Aceita CSV (tipo,valor,nota) ou STIX. Novos eventos geram alerta; o retro-hunt varre os últimos 7 dias dos IOCs manuais e os eventos recentes do feed de ameaça. O feed de ameaça (ThreatFox) fica no R2, não aparece nesta lista — veja o status abaixo.")}
      right={analyst ? (
        <div className="flex gap-2">
          <Button size="sm" variant="secondary" loading={busy} onClick={() => act(() => post("/api/soc/iocs/sync-feeds"), tr("Feeds sincronizados"))}>{tr("Sincronizar feeds")}</Button>
          <Button size="sm" variant="secondary" loading={busy} onClick={() => act(() => post("/api/soc/iocs/hunt"), tr("Retro-hunt concluído"))}>{tr("Retro-hunt")}</Button>
        </div>
      ) : undefined}>
      {loading ? <Loading /> : error ? (/403|todas as zonas/.test(error) ? <PlanNotice d={{ available: false, reason: "config", message: error }} /> : <ErrorBanner message={error} />) : (
        <div className="flex flex-col gap-3">
          {feeds && !feeds.r2Configured && (
            <Banner variant="secondary" title={tr("R2 (REPORTS) não configurado")}
              description={tr("Os feeds baixam normalmente, mas o resultado não fica disponível para checagem — descomente [[r2_buckets]] no wrangler.toml e faça o deploy.")} />
          )}
          {feeds && (
            <Banner variant="default" icon={<InfoIcon />} title={tr("Feed de ameaça (ThreatFox)")}
              description={feeds.threatfoxConfigured ? <FeedLine f={feeds.threatfox} /> : <div>{tr("ThreatFox: defina o secret THREATFOX_API_KEY para habilitar (Auth-Key grátis em auth.abuse.ch)")}</div>} />
          )}
          {analyst && (
            <div className="flex flex-col gap-2">
              <textarea className="min-h-20 w-full rounded-md border border-kumo-line bg-transparent p-2 font-mono text-xs" aria-label={tr("IOCs para importar")}
                placeholder={"ip,203.0.113.5,scanner\nua,sqlmap\nasn,64500\n# ou cole um bundle STIX"} value={text} onChange={(e) => setText(e.target.value)} />
              <div><Button size="sm" variant="primary" loading={busy} disabled={!text.trim()} onClick={() => act(async () => { await post("/api/soc/iocs/import", { text }); setText(""); }, tr("IOCs importados"))}>{tr("Importar")}</Button></div>
            </div>
          )}
          <DataTable rows={data!.items} search cols={[
            { key: "type", label: tr("Tipo"), render: (r) => <Badge variant="neutral">{r.type}</Badge> },
            { key: "value", label: tr("Valor"), render: (r) => <Mono>{r.value}</Mono> },
            { key: "source", label: tr("Fonte"), render: (r) => <Badge variant={r.source === "manual" || r.source === "csv" || r.source === "stix" ? "neutral" : "info"}>{SOURCE_LABEL[r.source] ?? r.source}</Badge> },
            { key: "hits", label: tr("Eventos"), num: true, render: (r) => fmtN(r.hits) },
            { key: "last_hit", label: tr("Último"), render: (r) => fmtDt(r.last_hit) },
            { key: "note", label: tr("Nota") },
            { key: "id", label: "", render: (r) => analyst ? <Button size="xs" variant="ghost" onClick={(e) => { e.stopPropagation(); act(() => api(`/api/soc/iocs/${r.id}`, { method: "DELETE" }), tr("IOC removido")); }}>{tr("Remover")}</Button> : null },
          ]} empty={tr("Nenhum IOC cadastrado.")} />
        </div>
      )}
    </Section>
  );
}

// ------------------------------------------------------------------ detecção
function Detection({ zoneId }: { zoneId: string }) {
  return (
    <div className="flex flex-col gap-4">
      <Section title={tr("Linha de base (mesma hora, 14 dias)")} description={tr("Compara as últimas 3 horas com as mesmas horas dos 14 dias anteriores (mediana). Evita alarme falso por sazonalidade diária.")}>
        <Optional<{ found: { zone: string; current: number; median: number; threshold: number; ratio: number; samples: number }[] }> path="/api/soc/baseline">
          {(d) => <DataTable rows={d.found} empty={tr("Nenhuma zona fora da linha de base.")} cols={[
            { key: "zone", label: tr("Zona") },
            { key: "current", label: tr("Últimas 3 h"), num: true },
            { key: "median", label: tr("Normal (mediana)"), num: true },
            { key: "threshold", label: tr("Limite"), num: true },
            { key: "ratio", label: tr("Vezes o normal"), num: true, render: (r) => <Badge variant={r.ratio >= 5 ? "red" : "orange"}>{r.ratio}x</Badge> },
            { key: "samples", label: tr("Dias comparados"), num: true },
          ]} />}
        </Optional>
      </Section>
      <Section title={tr("Anomalias (24 h x 24 h anteriores)")} description={tr("Volume 3x maior por host, país ou ASN e ASN nunca visto em caminhos administrativos.")}>
        <Optional<{ found: { zone: string; kind: string; dim: string; key: string; current: number; previous: number; ratio: number | null }[] }> path="/api/soc/anomalies">
          {(d) => <DataTable rows={d.found} empty={tr("Nenhuma anomalia.")} cols={[
            { key: "zone", label: tr("Zona") }, { key: "kind", label: tr("Tipo"), render: (r) => <Badge variant={r.kind === "volume" ? "orange" : "red"}>{r.kind === "volume" ? tr("volume") : tr("primeiro uso")}</Badge> },
            { key: "dim", label: tr("Dimensão") }, { key: "key", label: tr("Valor"), render: (r) => <Mono>{r.key}</Mono> },
            { key: "current", label: tr("Agora"), num: true }, { key: "previous", label: tr("Antes"), num: true },
          ]} />}
        </Optional>
      </Section>
      <Section title={tr("Atividade coordenada por bloco de IP (ASN)")}
        description={tr("Várias origens distintas do mesmo ASN, poucas requisições cada, espalhadas por boa parte da janela — scraping/automação distribuída (rotação de IP) que não aparece como pico de um IP só nem como anomalia de volume do ASN inteiro.")}>
        <Optional<{ found: { zone: string; asn: number | null; asn_desc: string; country: string | null; ips: number; events: number; mitigated: number; hosts: number; spreadHours: number; avgPerIp: number; prevIps: number; prevEvents: number }[] }> path="/api/soc/coordinated">
          {(d) => <DataTable rows={d.found} empty={tr("Nenhum bloco de IP com atividade coordenada.")} cols={[
            { key: "zone", label: tr("Zona") },
            { key: "asn", label: "ASN", render: (r) => <Mono>{r.asn ? `AS${r.asn}` : "—"} {r.asn_desc}</Mono> },
            { key: "country", label: tr("País") },
            { key: "ips", label: tr("IPs distintos"), num: true, render: (r) => <Badge variant={r.prevIps && r.ips >= 3 * Math.max(r.prevIps, 1) ? "red" : "orange"}>{fmtN(r.ips)}</Badge> },
            { key: "events", label: tr("Eventos"), num: true, render: (r) => fmtN(r.events) },
            { key: "avgPerIp", label: tr("Média/IP"), num: true },
            { key: "spreadHours", label: tr("Espalhado por"), num: true, render: (r) => tr("{0} h", [r.spreadHours]) },
            { key: "mitigated", label: tr("Mitigados"), num: true, render: (r) => fmtN(r.mitigated) },
            { key: "hosts", label: tr("Hosts"), num: true },
            { key: "prevIps", label: tr("IPs no período anterior"), num: true, render: (r) => fmtN(r.prevIps) },
          ]} />}
        </Optional>
      </Section>
      <Section title={tr("Cobertura de regras gerenciadas do WAF")} description={tr("Zonas sem o ruleset gerenciado ou com regras novas apenas em Log/desativadas (ex.: emergency release).")}>
        <Optional<{ zones: { zone: string; status: string; logOnlyCount?: number; disabled: number; newRules: string[]; logOnly: string[] }[] }> path="/api/soc/waf-coverage">
          {(d) => <DataTable rows={d.zones} cols={[
            { key: "zone", label: tr("Zona") },
            { key: "status", label: tr("Situação"), render: (r) => <Badge variant={r.status === "ok" ? "success" : "orange"}>{r.status === "ok" ? "ok" : r.status === "atenção" ? tr("atenção") : tr("sem ruleset gerenciado")}</Badge> },
            { key: "logOnlyCount", label: tr("Só em Log"), num: true, render: (r) => fmtN(r.logOnlyCount ?? 0) },
            { key: "disabled", label: tr("Desativadas"), num: true },
            { key: "newRules", label: tr("Novas"), render: (r) => r.newRules.join("; ") || "—" },
          ]} />}
        </Optional>
      </Section>
      <Section title="Page Shield" description={tr("Scripts de terceiros detectados na zona selecionada (depende do plano).")}>
        <Optional<{ total: number; newThisWeek: { url: string }[]; malicious: { url: string; categories: string[] }[]; scripts: { url: string; first_seen: string; malicious: boolean }[] }> path={`/api/soc/pageshield?zone_id=${zoneId}`}>
          {(d) => (
            <div className="flex flex-col gap-3">
              <div className="grid grid-cols-3 gap-3"><Kpi label={tr("Scripts")} value={fmtN(d.total)} /><Kpi label={tr("Novos (7 d)")} value={fmtN(d.newThisWeek.length)} /><Kpi label={tr("Suspeitos")} value={fmtN(d.malicious.length)} /></div>
              <DataTable rows={d.scripts} cols={[{ key: "url", label: "URL", render: (r) => <Mono>{r.url}</Mono> }, { key: "first_seen", label: tr("Visto em"), render: (r) => fmtDt(r.first_seen) },
                { key: "malicious", label: tr("Risco"), render: (r) => r.malicious ? <Badge variant="red">{tr("suspeito")}</Badge> : "—" }]} />
            </div>
          )}
        </Optional>
      </Section>
      <Section title={tr("Logins no Access")} description={tr("Falhas, países incomuns e viagem impossível (países diferentes em menos de 2 h).")}>
        <Optional<{ total: number; failures: number; users: { user: string; n: number; fails: number; countries: string[] }[]; impossibleTravel: { user: string; from: string; to: string; at: string; minutes: number }[] }> path="/api/soc/access">
          {(d) => (
            <div className="flex flex-col gap-3">
              <div className="grid grid-cols-2 gap-3"><Kpi label={tr("Logins analisados")} value={fmtN(d.total)} /><Kpi label={tr("Falhas")} value={fmtN(d.failures)} /></div>
              {d.impossibleTravel.length > 0 && <Banner variant="error" title={tr("Possível viagem impossível")} description={d.impossibleTravel.map((t) => `${t.user}: ${t.from}→${t.to} (${t.minutes} min)`).join(" · ")} />}
              <DataTable rows={d.users} cols={[{ key: "user", label: tr("Usuário") }, { key: "n", label: tr("Logins"), num: true }, { key: "fails", label: tr("Falhas"), num: true }, { key: "countries", label: tr("Países"), render: (r) => r.countries.join(", ") }]} />
            </div>
          )}
        </Optional>
      </Section>
    </div>
  );
}

// ------------------------------------------------------------------ SOC
interface Metrics { incidents: number; mttdMin: number | null; mttaMin: number | null; mttrMin: number | null; bySeverity: Record<string, { total: number; open: number }>; openAging: Record<string, number>; slaAckMinutes: number; slaBreached: number }
const mins = (m: number | null) => (m === null ? "—" : m < 120 ? `${m} min` : `${(m / 60).toFixed(1)} h`);

interface Offender { client_ip: string; asn_desc: string | null; country: string | null; host: string | null; n: number; last: string }
interface SampleEvent { datetime: string; zone_id: string; host: string; method: string; path: string; client_ip: string; country: string | null; action: string | null; edge_status: number | null; description: string | null; hunt_match: string | null }
interface TechniqueDrilldown { techniqueId: string; since: string; total: number; offenders: Offender[]; sample: SampleEvent[] }

function TechniqueModal({ tech, days, onClose }: { tech: { id: string; name: string; tactic: string } | null; days: number; onClose: () => void }) {
  const { data, error, loading } = useApi(
    () => (tech ? api<TechniqueDrilldown>(`/api/soc/mitre/technique?days=${days}&id=${encodeURIComponent(tech.id)}`) : Promise.resolve(null)),
    [tech?.id, days],
  );
  return (
    <Dialog.Root open={!!tech} onOpenChange={(open) => { if (!open) onClose(); }}>
      <Dialog size="xl" className="w-full p-6">
        {tech && (
          <>
            <Dialog.Title className="text-lg font-semibold">{tech.id} — {tech.name}</Dialog.Title>
            <Dialog.Description className="mt-1 text-kumo-subtle">{tech.tactic} · {tr("últimos {0} dias", [String(days)])}</Dialog.Description>
            <div className="mt-4 max-h-[70vh] overflow-y-auto">
              {loading ? <Loading /> : error ? <ErrorBanner message={error} /> : !data || data.total === 0 ? (
                <Text variant="secondary">{tr("Nenhum evento do WAF casou com essa técnica no período.")}</Text>
              ) : (
                <div className="flex flex-col gap-4">
                  <Text size="sm" variant="secondary">{tr("{0} eventos no período.", [fmtN(data.total)])}</Text>
                  <div>
                    <Text size="sm" bold>{tr("Principais origens")}</Text>
                    <DataTable rows={data.offenders} cols={[
                      { key: "client_ip", label: "IP", render: (r) => <Mono>{r.client_ip || "—"}</Mono> },
                      { key: "asn_desc", label: "ASN", render: (r) => r.asn_desc || "—" },
                      { key: "country", label: tr("País"), render: (r) => r.country || "—" },
                      { key: "host", label: "Host" },
                      { key: "n", label: tr("Eventos"), num: true, render: (r) => fmtN(r.n) },
                      { key: "last", label: tr("Último"), render: (r) => fmtDt(r.last) },
                    ]} empty={tr("Sem dados.")} search={false} />
                  </div>
                  <div>
                    <Text size="sm" bold>{tr("Amostra de eventos recentes")}</Text>
                    <DataTable rows={data.sample} cols={[
                      { key: "datetime", label: tr("Quando"), render: (r) => fmtDt(r.datetime) },
                      { key: "host", label: "Host" },
                      { key: "method", label: tr("Método") },
                      { key: "path", label: tr("Caminho"), render: (r) => <Mono>{(r.path || "").slice(0, 60)}</Mono> },
                      { key: "client_ip", label: "IP", render: (r) => <Mono>{r.client_ip || "—"}</Mono> },
                      { key: "country", label: tr("País"), render: (r) => r.country || "—" },
                      { key: "action", label: tr("Ação"), render: (r) => <Badge variant={r.action === "block" || r.action === "challenge" || r.action === "managed_challenge" ? "red" : "neutral"}>{r.action || "—"}</Badge> },
                      { key: "edge_status", label: "HTTP", num: true },
                      { key: "hunt_match", label: tr("Casou com"), render: (r) => r.hunt_match || r.description || "—" },
                    ]} empty={tr("Sem amostra.")} search={false} />
                  </div>
                </div>
              )}
            </div>
            <div className="mt-5 flex justify-end">
              <Dialog.Close render={(p) => <Button {...p} variant="secondary">{tr("Fechar")}</Button>} />
            </div>
          </>
        )}
      </Dialog>
    </Dialog.Root>
  );
}

function Mitre({ days }: { days: number }) {
  const { data, error, loading } = useApi(() => api<{ total: number; tactics: { tactic: string; techniques: { id: string; name: string; count: number }[] }[] }>(`/api/soc/mitre?days=${days}`), [days]);
  const [sel, setSel] = useState<{ id: string; name: string; tactic: string } | null>(null);
  if (loading) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  const max = Math.max(1, ...data!.tactics.flatMap((t) => t.techniques.map((x) => x.count)));
  return (
    <Section title={tr("Mapa MITRE ATT&CK")} description={tr("Técnicas observadas nos eventos do WAF. Clique numa técnica para ver as origens e os eventos. A camada exportada abre no ATT&CK Navigator.")}
      right={<Button size="sm" variant="secondary" onClick={() => { window.location.href = `/api/soc/mitre.layer?days=${days}`; }}>{tr("Exportar camada (Navigator)")}</Button>}>
      <div className="grid gap-3" style={{ gridTemplateColumns: "repeat(auto-fit,minmax(180px,1fr))" }}>
        {data!.tactics.map((t) => (
          <div key={t.tactic}>
            <Text size="sm" bold>{t.tactic}</Text>
            <div className="mt-1 flex flex-col gap-1">
              {t.techniques.map((x) => (
                <div key={x.id} title={`${x.id} — ${x.count} (${tr("clique para detalhar")})`} role="button" tabIndex={0}
                  onClick={() => setSel({ id: x.id, name: x.name, tactic: t.tactic })}
                  onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") setSel({ id: x.id, name: x.name, tactic: t.tactic }); }}
                  className="cursor-pointer rounded px-2 py-1 text-xs transition-all duration-150 hover:scale-[1.03] hover:shadow-md hover:ring-1 hover:ring-kumo-blue-text focus:outline-none focus:ring-1 focus:ring-kumo-blue-text"
                  style={{ background: x.count ? `rgba(239,68,68,${0.15 + 0.7 * (x.count / max)})` : "rgba(128,128,128,0.10)" }}>
                  {x.id} {x.name}{x.count ? ` · ${fmtN(x.count)}` : ""}
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
      <TechniqueModal tech={sel} days={days} onClose={() => setSel(null)} />
    </Section>
  );
}

interface Probe { at: string; host: string; probe: string; status: number | null; verdict: string }
function Smoke({ zoneId }: { zoneId: string }) {
  const analyst = useAnalyst();
  const toast = useKumoToastManager();
  const [n, setN] = useState(0);
  const [busy, setBusy] = useState(false);
  const { data, error, loading } = useApi(() => api<{ available?: boolean; message?: string; results: Probe[] } & Partial<Unavail>>(`/api/soc/probe?zone_id=${zoneId}`), [zoneId, n]);
  const run = async () => {
    setBusy(true);
    try { const r = await post<{ note?: string } & Partial<Unavail>>("/api/soc/probe", { zone_id: zoneId }); markFresh(); toast.add({ title: tr("Teste concluído"), description: r.note }); setN((x) => x + 1); }
    catch (e) { toast.add({ title: tr("Falha"), description: (e as Error).message }); } finally { setBusy(false); }
  };
  return (
    <Section title={tr("Teste de fumaça do WAF")} description={tr("Envia sondas inofensivas (XSS, SQLi, traversal, .env, UA de scanner) aos hosts com proxy da zona e verifica se foram bloqueadas.")}
      right={analyst && data?.available !== false ? <Button size="sm" variant="secondary" loading={busy} onClick={run}>{tr("Executar teste")}</Button> : undefined}>
      {loading ? <Loading /> : error ? <ErrorBanner message={error} /> : (
        <div className="flex flex-col gap-3">
          {isUnavail(data) && <PlanNotice d={data as Unavail} />}
          <DataTable rows={data!.results ?? []} empty={tr("Nenhum teste executado.")} cols={[
            { key: "at", label: tr("Quando"), render: (r) => fmtDt(r.at) }, { key: "host", label: "Host" }, { key: "probe", label: tr("Sonda") }, { key: "status", label: "HTTP" },
            { key: "verdict", label: tr("Resultado"), render: (r) => <Badge variant={r.verdict === "passou" ? "red" : r.verdict === "erro" ? "neutral" : "success"}>{tr(r.verdict)}</Badge> },
          ]} />
        </div>
      )}
    </Section>
  );
}

function Metrics({ days }: { days: number }) {
  const { data, error, loading } = useApi(() => api<Metrics>(`/api/soc/metrics?days=${days}`), [days]);
  if (loading) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  const m = data!;
  return (
    <Section title={tr("Métricas de SOC e SLA")} description={tr("MTTD: criação do incidente desde o primeiro evento. MTTA: até a primeira ação humana. MTTR: até resolver. Escalonamento após {0} min sem reconhecer Crítica/Alta.", [m.slaAckMinutes])}>
      <div className="flex flex-col gap-3">
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
          <Kpi label={tr("Incidentes")} value={fmtN(m.incidents)} /><Kpi label="MTTD" value={mins(m.mttdMin)} /><Kpi label="MTTA" value={mins(m.mttaMin)} />
          <Kpi label="MTTR" value={mins(m.mttrMin)} /><Kpi label={tr("SLA estourado")} value={fmtN(m.slaBreached)} />
        </div>
        <DataTable rows={Object.entries(m.bySeverity).map(([s, v]) => ({ s, ...v }))} cols={[{ key: "s", label: tr("Severidade") }, { key: "total", label: "Total", num: true }, { key: "open", label: tr("Abertos"), num: true }]} />
        <Text size="sm" variant="secondary">{tr("Abertos por idade")}: {Object.entries(m.openAging).map(([k, v]) => `${k}: ${v}`).join(" · ")}</Text>
      </div>
    </Section>
  );
}

// ------------------------------------------------------------------ páginas
type Sub = "detect" | "iocs" | "soc" | "tools";
export function SocPage({ zoneId, initial = "detect" }: { zoneId: string; initial?: Sub }) {
  const [sub, setSub] = useState<Sub>(initial);
  const [days, setDays] = useState("7");
  const subs: Record<Sub, string> = { detect: tr("Detecção"), iocs: "IOCs", soc: tr("SOC e MITRE"), tools: tr("Ferramentas") };
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        {(Object.keys(subs) as Sub[]).map((k) => <Button key={k} size="sm" variant={sub === k ? "primary" : "ghost"} onClick={() => setSub(k)}>{subs[k]}</Button>)}
        {sub === "soc" && <Select aria-label={tr("Período")} className="ml-auto w-32" value={days} onValueChange={(v) => v && setDays(String(v))} items={{ "7": tr("7 dias"), "30": tr("30 dias"), "90": tr("90 dias") }} />}
      </div>
      {sub === "detect" && <Detection zoneId={zoneId} />}
      {sub === "iocs" && <Iocs />}
      {sub === "soc" && <><Metrics days={Number(days)} /><Mitre days={Number(days)} /><Smoke zoneId={zoneId} /></>}
      {sub === "tools" && <><DecoderTool /><SimulatorTool zoneId={zoneId} /></>}
      <Text size="xs" variant="secondary"><InfoIcon className="inline" /> {tr("Onde o plano ou a configuração não oferece o recurso, aparece o aviso \"Recurso ausente devido ao plano\".")}</Text>
    </div>
  );
}

interface AiUse { provider: string; model: string; bound: boolean; unlimited: boolean;
  limits: { neurons: number | null; usd: number | null; calls: number | null; perUser: number | null; freeNeurons: number };
  used: { neurons: number | null; usd: number | null; calls: number; blocked: number; myCalls: number }; estimatedUsd: number; knownModel: boolean }

function AiUsage({ refresh }: { refresh: number }) {
  const { data } = useApi(() => api<AiUse>("/api/soc/ai.usage"), [refresh]);
  if (!data) return null;
  const external = data.provider !== "workers-ai";
  return (
    <div className="mb-3 rounded-lg border border-kumo-line p-3 text-sm">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {external ? (
          <Kpi label={tr("Gasto hoje ({0})", [data.provider])} value={`US$ ${(data.used.usd ?? 0).toFixed(4)} / ${data.limits.usd === null ? "∞" : `US$ ${data.limits.usd.toFixed(2)}`}`} sub={tr("teto configurável em AI_DAILY_USD_EXTERNAL")} />
        ) : (
          <Kpi label={tr("Neurons hoje")} value={`${fmtN(data.used.neurons ?? 0)} / ${data.limits.neurons === null ? "∞" : fmtN(data.limits.neurons)}`} sub={tr("franquia grátis: {0}/dia", [fmtN(data.limits.freeNeurons)])} />
        )}
        <Kpi label={tr("Chamadas hoje")} value={`${data.used.calls} / ${data.limits.calls ?? "∞"}`} sub={tr("suas: {0} / {1}", [data.used.myCalls, data.limits.perUser ?? "∞"])} />
        <Kpi label={tr("Gasto estimado hoje")} value={`US$ ${data.estimatedUsd.toFixed(4)}`} sub={!external && data.estimatedUsd === 0 ? tr("dentro da franquia grátis") : tr("acima da franquia")} />
        <Kpi label={tr("Bloqueios hoje")} value={fmtN(data.used.blocked)} sub={data.unlimited ? tr("SEM LIMITE (AI_UNLIMITED)") : tr("trava ativa")} />
      </div>
      <Text size="xs" variant="secondary">{tr("Provedor: {0}. Modelo: {1}. O contador é do painel; a franquia/teto é da conta inteira e zera às 00:00 UTC.", [data.provider, data.model])}{!data.knownModel ? ` ${tr("Modelo fora da tabela: o gasto é estimado de forma pessimista.")}` : ""}</Text>
    </div>
  );
}

// ------------------------------------------------------------------ extras do incidente
interface Step { id: string; phase: string; text: string; done: boolean; by?: string }
interface FileItem { id: string; kind: string; filename: string; size_bytes: number; sha256: string; created_at: string }

export function IncidentExtras({ incidentId, zoneId, ips }: { incidentId: number; zoneId: string; ips: string[] }) {
  const analyst = useAnalyst();
  const toast = useKumoToastManager();
  const [n, setN] = useState(0);
  const [busy, setBusy] = useState("");
  const [ai, setAi] = useState<{ summary?: string; note?: string } | Unavail | null>(null);
  const pb = useApi(() => api<{ steps: Step[] }>(`/api/soc/playbook/${incidentId}`), [incidentId, n]);
  const files = useApi(() => api<{ items: FileItem[] }>(`/api/incidents/${incidentId}/files`), [incidentId, n]);
  const act = async (key: string, fn: () => Promise<unknown>, ok: string) => {
    setBusy(key);
    try { const r = await fn(); markFresh(); if (isUnavail(r)) setAi(r); else toast.add({ title: ok }); setN((x) => x + 1); return r; }
    catch (e) { toast.add({ title: tr("Falha"), description: (e as Error).message }); } finally { setBusy(""); }
  };
  const download = (id: string) => { window.location.href = `/api/files/${id}/download`; };
  return (
    <div className="flex flex-col gap-4">
      <Section title={tr("Playbook")} description={tr("Checklist de contenção, erradicação e recuperação, com quem concluiu cada etapa.")}>
        {pb.loading ? <Loading /> : pb.error ? <ErrorBanner message={pb.error} /> : (
          <div className="flex flex-col gap-1">
            {pb.data!.steps.map((s) => (
              <label key={s.id} className="flex items-start gap-2 text-sm">
                <input type="checkbox" checked={s.done} disabled={!analyst} onChange={(e) => act(s.id, () => post(`/api/soc/playbook/${incidentId}`, { step: s.id, done: e.target.checked }), tr("Etapa atualizada"))} />
                <span><Badge variant="neutral">{s.phase}</Badge> {s.text}{s.done && s.by ? <Text size="xs" variant="secondary"> — {s.by}</Text> : null}</span>
              </label>
            ))}
          </div>
        )}
      </Section>
      <Section title={tr("Simulação de impacto")} description={tr("Antes de bloquear, veja o que os IPs do incidente representam nos eventos retidos.")}>
        <SimulateInline zoneId={zoneId} field="ip" value={ips.slice(0, 20).join(",")} />
      </Section>
      <Section title={tr("Evidências e relatório")} description={tr("Snapshot dos eventos em NDJSON com SHA-256 no R2 (feito também ao resolver), relatório do incidente em PDF (com logo e resumo por IA) e o resumo por IA em si.")}
        right={analyst ? <div className="flex gap-2">
          <Button size="sm" variant="secondary" loading={busy === "ev"} onClick={() => act("ev", () => post(`/api/incidents/${incidentId}/evidence`), tr("Evidências preservadas"))}>{tr("Preservar evidências")}</Button>
          <Button size="sm" variant="secondary" loading={busy === "ai"} onClick={async () => { const r = await act("ai", () => post<{ summary?: string; note?: string }>("/api/soc/ai", { incident_id: incidentId }), tr("Resumo gerado")); if (r && !isUnavail(r)) setAi(r as { summary?: string }); }}>{tr("Gerar resumo por IA")}</Button>
          <Button size="sm" variant="primary" loading={busy === "pdf"} onClick={async () => {
            const r = await act("pdf", () => post<{ file: FileItem; ai?: { summary?: string; note?: string } | Unavail }>(`/api/incidents/${incidentId}/report`), tr("Relatório gerado"));
            if (r && !isUnavail(r) && (r as { ai?: unknown }).ai) setAi((r as { ai: { summary?: string; note?: string } | Unavail }).ai);
          }}>{tr("Gerar relatório PDF")}</Button></div> : undefined}>
        {files.loading ? <Loading /> : files.error ? <ErrorBanner message={files.error} /> : (
          <DataTable rows={files.data!.items} empty={tr("Nenhum arquivo ainda. Exige o bucket R2 configurado.")} cols={[
            { key: "filename", label: tr("Arquivo") }, { key: "created_at", label: tr("Criado"), render: (r) => fmtDt(r.created_at) },
            { key: "sha256", label: "SHA-256", render: (r) => <Mono>{r.sha256.slice(0, 16)}…</Mono> },
            { key: "id", label: "", render: (r) => analyst ? <Button size="xs" variant="ghost" onClick={() => download(r.id)}>{tr("Baixar")}</Button> : null },
          ]} />
        )}
        <div className="mt-3 border-t border-kumo-line pt-3">
          <Text size="sm" variant="secondary">{tr("Resumo por IA (Workers AI, com e-mails e IPs mascarados). Gerado também — e incluído no PDF — ao clicar em \"Gerar relatório PDF\". Revise antes de usar.")}</Text>
          <AiUsage refresh={n} />
          {ai && (isUnavail(ai) ? <PlanNotice d={ai} /> : <div className="whitespace-pre-wrap text-sm">{ai.summary}<div className="mt-2"><Badge variant="neutral">{ai.note}</Badge></div></div>)}
        </div>
      </Section>
    </div>
  );
}

// ------------------------------------------------------------------ chat com IA sobre o incidente

interface ChatMsg { role: "user" | "assistant"; text: string }

/** Chat multi-turno sobre um incidente: cada pergunta reenvia o histórico (o Workers AI não guarda
 * estado) junto com o contexto do incidente, montado no servidor. Não persiste entre recarregamentos. */
export function IncidentChat({ incidentId }: { incidentId: number }) {
  const [msgs, setMsgs] = useState<ChatMsg[]>([]);
  const [q, setQ] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<Unavail | null>(null);

  const send = async () => {
    const text = q.trim();
    if (!text || busy) return;
    const next = [...msgs, { role: "user" as const, text }];
    setMsgs(next); setQ(""); setBusy(true); setNotice(null);
    try {
      const r = await post<{ available: true; reply: string; note?: string } | Unavail>("/api/soc/chat", { incident_id: incidentId, messages: next });
      if (isUnavail(r)) setNotice(r);
      else setMsgs((m) => [...m, { role: "assistant", text: r.reply }]);
    } catch (e) {
      setNotice({ available: false, reason: "config", message: (e as Error).message });
    } finally { setBusy(false); }
  };

  return (
    <Section title={tr("Perguntar à IA sobre este incidente")}
      description={tr("Chat com o mesmo contexto do resumo por IA (dados mascarados). Não substitui investigação própria — revise antes de usar.")}>
      <div className="flex flex-col gap-2">
        {msgs.length === 0 && <Text size="sm" variant="secondary">{tr("Ex.: \"quais IPs tiveram mais eventos?\", \"essa técnica já apareceu em outro incidente?\"")}</Text>}
        <div className="flex max-h-80 flex-col gap-2 overflow-y-auto">
          {msgs.map((m, i) => (
            <div key={i} className={`max-w-[90%] rounded-lg p-2 text-sm whitespace-pre-wrap ${m.role === "user" ? "self-end bg-kumo-brand text-white" : "self-start bg-kumo-surface-hover"}`}>
              {m.text}
            </div>
          ))}
          {busy && <div className="self-start rounded-lg bg-kumo-surface-hover p-2 text-sm text-kumo-subtle">{tr("Pensando…")}</div>}
        </div>
        {notice && <PlanNotice d={notice} />}
        <div className="flex gap-2">
          <Input className="flex-1" placeholder={tr("Pergunte sobre este incidente…")} value={q}
            onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); } }} disabled={busy} />
          <Button size="sm" variant="primary" loading={busy} onClick={send} disabled={!q.trim()}>{tr("Enviar")}</Button>
        </div>
      </div>
    </Section>
  );
}
