// Menu "Configurações do painel": valores editáveis (salvos no D1), estado da edição na Cloudflare e auditoria.

import { Activity } from "./Activity";
import { useEffect, useState } from "react";
import { Badge, Banner, Button, InputArea, Input, LayerCard, Select, Tabs, Text, useKumoToastManager } from "@cloudflare/kumo";
import { CheckCircleIcon, LockKeyIcon, WarningIcon } from "@phosphor-icons/react";
import { api, fmtDt } from "./lib";
import { DataTable, ErrorBanner, Loading, Mono, useApi } from "./ui";
import type { Catalog } from "./write";
import { Appearance } from "./Appearance";
import { AlertsTab } from "./AlertsTab";
import { CfAudit } from "./CfAudit";
import { Approvals } from "./Approvals";
import { tr } from "./i18n";

interface Item {
  key: string; label: string; help: string; kind: "list-ip" | "int" | "entries" | "json-acl" | "enum" | "text";
  min?: number; max?: number; options?: string[]; group: "hunting" | "dados" | "acesso" | "ia";
  value: string; source: "painel" | "wrangler" | "padrão"; updated_at: string | null; updated_by: string | null;
}
interface ConfigData {
  items: Item[]; write: Catalog; me: { email: string; scope: "all" | "restricted" };
  aiSecrets: { anthropic: boolean; openai: boolean; gemini: boolean };
}
interface AuditRow { id: number; at: string; actor: string; zone_name: string | null; action: string; target: string; before: string; after: string; result: string }

const SOURCE: Record<Item["source"], { label: string; variant: "blue" | "neutral" | "outline" }> = {
  painel: { label: tr("definido no painel"), variant: "blue" },
  wrangler: { label: tr("do wrangler.toml"), variant: "neutral" },
  padrão: { label: tr("padrão"), variant: "outline" },
};

// Listas são guardadas separadas por vírgula e editadas uma por linha.
const toEdit = (it: Item) => it.kind === "list-ip" || it.kind === "entries" ? it.value.split(",").filter(Boolean).join("\n")
  : it.kind === "json-acl" && it.value ? JSON.stringify(JSON.parse(it.value), null, 2) : it.value;

function Field({ it, locked, onSaved }: { it: Item; locked?: string; onSaved: () => void }) {
  const toasts = useKumoToastManager();
  const [v, setV] = useState(toEdit(it));
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  useEffect(() => { setV(toEdit(it)); setErr(undefined); }, [it.value]); // eslint-disable-line react-hooks/exhaustive-deps
  const dirty = v !== toEdit(it);

  const call = async (method: "PUT" | "DELETE") => {
    setBusy(true); setErr(undefined);
    try {
      await api(`/api/config/${it.key}`, { method, body: method === "PUT" ? JSON.stringify({ value: v }) : undefined, headers: { "Content-Type": "application/json" } });
      toasts.add({ title: method === "PUT" ? tr("Configuração salva") : tr("Voltou ao valor do wrangler.toml"), description: it.label });
      onSaved();
    } catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  };

  const multi = it.kind === "list-ip" || it.kind === "entries" || it.kind === "json-acl";
  return (
    <div className="flex flex-col gap-2 border-b border-kumo-hairline pb-5 last:border-0 last:pb-0">
      <div className="flex flex-wrap items-center gap-2">
        <Text bold>{it.label}</Text>
        <Badge variant={SOURCE[it.source].variant}>{SOURCE[it.source].label}</Badge>
        {it.updated_by && <Text variant="secondary" size="xs">{tr("por")} {it.updated_by} {tr("em")} {fmtDt(it.updated_at)}</Text>}
      </div>
      <Text variant="secondary" size="sm">{it.help}</Text>
      {multi ? (
        <InputArea aria-label={it.label} value={v} onValueChange={setV} disabled={!!locked} minRows={it.kind === "json-acl" ? 6 : 4} maxRows={16}
          className={it.kind === "json-acl" ? "font-mono text-[13px]" : ""} variant={err ? "error" : "default"} />
      ) : it.kind === "enum" ? (
        <Select aria-label={it.label} className="w-60" value={v || it.options?.[0]} disabled={!!locked}
          onValueChange={(val) => setV(String(val))} items={Object.fromEntries((it.options ?? []).map((o) => [o, o]))} />
      ) : it.kind === "text" ? (
        <Input aria-label={it.label} className="w-72" value={v} disabled={!!locked} onChange={(e) => setV(e.target.value)} />
      ) : (
        <Input aria-label={it.label} className="w-40" type="number" min={it.min} max={it.max} value={v} disabled={!!locked} onChange={(e) => setV(e.target.value)} />
      )}
      {err && <span className="text-sm text-kumo-danger">{err}</span>}
      {locked ? <Text variant="secondary" size="xs"><LockKeyIcon className="inline" /> {locked}</Text> : (
        <div className="flex gap-2">
          <Button size="sm" variant="primary" disabled={!dirty} loading={busy} onClick={() => call("PUT")}>{tr("Salvar")}</Button>
          {dirty && <Button size="sm" variant="ghost" onClick={() => setV(toEdit(it))}>{tr("Descartar")}</Button>}
          {it.source === "painel" && <Button size="sm" variant="secondary" disabled={busy} onClick={() => call("DELETE")}>{tr("Voltar ao wrangler.toml")}</Button>}
        </div>
      )}
    </div>
  );
}

interface TokenInfo { kind: "user" | "account" | "unknown"; status?: string; expires_on?: string | null; error?: string }

function TokenCard() {
  const { data, error } = useApi(() => api<{ read: TokenInfo | null; write: TokenInfo | null }>("/api/token"), []);
  if (error) return null;
  if (!data) return <Loading />;
  const row = (label: string, t: TokenInfo | null) => {
    if (!t) return null;
    const days = t.expires_on ? Math.ceil((Date.parse(t.expires_on) - Date.now()) / 86400_000) : null;
    return (
      <div key={label} className="flex flex-col gap-1.5 border-b border-kumo-hairline pb-3 last:border-0 last:pb-0">
        <div className="flex flex-wrap items-center gap-2">
          <Text bold>{label}</Text>
          <Badge variant={t.kind === "account" ? "blue" : t.kind === "user" ? "neutral" : "outline"}>
            {t.kind === "account" ? tr("Token de conta") : t.kind === "user" ? tr("Token de pessoa") : tr("Não identificado")}
          </Badge>
          {t.status && <Badge variant={t.status === "active" ? "success" : "red"} appearance="dot">{t.status === "active" ? tr("ativo") : t.status}</Badge>}
          <Text variant="secondary" size="sm">{t.expires_on ? tr("expira em {0}{1}", [fmtDt(t.expires_on), days !== null ? ` (${days} dias)` : ""]) : t.kind !== "unknown" ? tr("sem data de expiração") : ""}</Text>
        </div>
        {t.kind === "user" && <Text variant="secondary" size="xs">{tr("Token de pessoa deixa de funcionar se esse usuário sair da conta. Funciona igual ao de conta no painel: pode trocar quando quiser, só regravando o segredo.")}</Text>}
        {days !== null && days <= 14 && <span className="text-xs text-kumo-danger">{tr("Expira em breve: gere um novo e regrave o segredo.")}</span>}
        {t.error && <Text variant="secondary" size="xs">{t.error}</Text>}
      </div>
    );
  };
  return (
    <LayerCard>
      <LayerCard.Secondary>{tr("Token em uso")}</LayerCard.Secondary>
      <LayerCard.Primary className="flex flex-col gap-3">
        {row(data.write ? "Coleta (somente leitura)" : tr("Coleta e edição"), data.read)}
        {row(tr("Edição (CF_API_TOKEN_WRITE)"), data.write)}
      </LayerCard.Primary>
    </LayerCard>
  );
}

function WriteStatus({ w }: { w: Catalog }) {
  return (
    <div className="flex flex-col gap-4">
      <TokenCard />
      {w.enabled ? (
        <Banner variant="default" icon={<CheckCircleIcon weight="fill" />} title={tr("Edição na Cloudflare ligada")}
          description={w.separateToken ? tr("As alterações usam o token de escrita separado (CF_API_TOKEN_WRITE).") :
            tr("As alterações usam o mesmo token da coleta (CF_API_TOKEN). Recomendado: um token de escrita separado.")} />
      ) : (
        <Banner variant="alert" icon={<WarningIcon weight="fill" />} title={tr("Edição na Cloudflare desligada")}
          description={tr("Por segurança, isso só se liga no deploy, não pela tela. Siga os passos abaixo.")} />
      )}
      <LayerCard>
        <LayerCard.Secondary>{tr("Como ligar")}</LayerCard.Secondary>
        <LayerCard.Primary className="flex flex-col gap-3 text-sm">
          <Text>{tr("1. Crie um token (de preferência")} <b>{tr("da conta")}</b>{tr(") só com as permissões de edição que quiser usar, limitado às zonas do painel:")}</Text>
          <DataTable rows={[
            { recurso: tr("Bloquear/desafiar IP, ASN, país"), perm: "Zone · Firewall Services · Edit" },
            { recurso: tr("Ativar/desativar e mudar ação de regras do WAF"), perm: "Zone · Zone WAF · Edit" },
            { recurso: tr("Nível de segurança, SSL, TLS, HSTS, HTTPS"), perm: "Zone · Zone Settings · Edit" },
            { recurso: tr("Proxy e edição de registros DNS"), perm: "Zone · DNS · Edit" },
          ]} cols={[{ key: "recurso", label: tr("Recurso no painel") }, { key: "perm", label: tr("Permissão do token") }]} />
          <Text>{tr("2. Grave como segredo separado:")} <Mono>npx wrangler secret put CF_API_TOKEN_WRITE</Mono> {tr("(ou dê as permissões ao token atual).")}</Text>
          <Text>{tr("3. No")} <Mono>wrangler.toml</Mono>{tr(", em")} <Mono>[vars]</Mono>: <Mono>ALLOW_WRITE = "true"</Mono> {tr("e rode")} <Mono>npm run deploy</Mono>.</Text>
          <Text variant="secondary" size="sm">
            {tr("Proteções: só analistas, só nas zonas liberadas ao usuário, confirmação com antes → depois, no máximo")} {w.maxPerHour} {tr("alterações por hora por usuário, regras de IP com validade removidas automaticamente e tudo registrado na aba Auditoria. Para desligar na hora:")} <Mono>ALLOW_WRITE = "false"</Mono> {tr("e deploy.")}
          </Text>
        </LayerCard.Primary>
      </LayerCard>
    </div>
  );
}

const ACTION_PT: Record<string, string> = {
  "config.update": tr("Configuração do painel"), "config.reset": tr("Configuração restaurada"),
  "ip_rule.create": tr("Regra de IP criada"), "ip_rule.delete": tr("Regra de IP removida"), "ip_rule.expire": tr("Regra de IP expirada"),
  "waf_rule.update": tr("Regra do WAF"), "setting.update": tr("Configuração da zona"), "dns.update": "DNS",
  "approval.request": tr("Pedido de aprovação"), "approval.approve": tr("Pedido aprovado"), "approval.reject": tr("Pedido rejeitado"),
};
const short = (s: string) => { try { const v = JSON.parse(s); return v === null ? "—" : typeof v === "string" ? v : JSON.stringify(v); } catch { return s; } };

const pretty = (s: string) => { try { return JSON.stringify(JSON.parse(s), null, 2); } catch { return s; } };

function Audit() {
  const { data, error, loading } = useApi(() => api<AuditRow[]>("/api/audit?days=90"), []);
  const [actor, setActor] = useState("");
  const [action, setAction] = useState("");
  const [result, setResult] = useState("");
  const [open, setOpen] = useState<AuditRow | null>(null);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  const rows = data || [];
  const actors = [...new Set(rows.map((r) => r.actor))].sort();
  const actions = [...new Set(rows.map((r) => r.action))].sort();
  const filtered = rows.filter((r) =>
    (!actor || r.actor === actor) && (!action || r.action === action) &&
    (!result || (result === "ok" ? r.result === "ok" : r.result !== "ok")));
  const pending = filtered.length === 0 && (actor || action || result);

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <Select aria-label={tr("Quem")} size="sm" className="w-44" value={actor || "all"} onValueChange={(v) => setActor(v === "all" ? "" : String(v))}
          items={{ all: tr("Todos os autores"), ...Object.fromEntries(actors.map((a) => [a, a])) }} />
        <Select aria-label={tr("O quê")} size="sm" className="w-56" value={action || "all"} onValueChange={(v) => setAction(v === "all" ? "" : String(v))}
          items={{ all: tr("Todas as ações"), ...Object.fromEntries(actions.map((a) => [a, ACTION_PT[a] || a])) }} />
        <Select aria-label={tr("Resultado")} size="sm" className="w-40" value={result || "all"} onValueChange={(v) => setResult(v === "all" ? "" : String(v))}
          items={{ all: tr("Qualquer resultado"), ok: tr("Só sucesso"), erro: tr("Só erro") }} />
        {(actor || action || result) && <Button size="sm" variant="secondary" onClick={() => { setActor(""); setAction(""); setResult(""); }}>{tr("Limpar filtros")} ✕</Button>}
      </div>
      <LayerCard className="overflow-hidden p-0">
        <DataTable<AuditRow> rows={filtered} search onRow={(r) => setOpen(r)}
          empty={pending ? tr("Nenhum registro com esses filtros.") : tr("Nenhuma alteração registrada nos últimos 90 dias.")} cols={[
          { key: "at", label: tr("Quando"), render: (r) => <span className="whitespace-nowrap">{fmtDt(r.at)}</span> },
          { key: "actor", label: tr("Quem") },
          { key: "action", label: tr("O quê"), render: (r) => ACTION_PT[r.action] || r.action },
          { key: "zone_name", label: tr("Zona"), render: (r) => r.zone_name || "—" },
          { key: "target", label: tr("Alvo"), render: (r) => <Mono>{r.target}</Mono> },
          { key: "before", label: tr("Antes"), render: (r) => <span className="line-clamp-2 max-w-56 font-mono text-xs">{short(r.before)}</span> },
          { key: "after", label: tr("Depois"), render: (r) => <span className="line-clamp-2 max-w-56 font-mono text-xs">{short(r.after)}</span> },
          { key: "result", label: tr("Resultado"), render: (r) => r.result === "ok" ? <Badge variant="success" appearance="dot">{tr("ok")}</Badge> : <span className="text-kumo-danger text-xs">{r.result}</span> },
        ]} />
      </LayerCard>
      {open && (
        <LayerCard>
          <LayerCard.Secondary className="flex flex-wrap items-center justify-between gap-2">
            <span>{tr("Detalhe do registro #{0}", [open.id])}</span>
            <Button size="sm" variant="secondary" onClick={() => setOpen(null)}>{tr("Fechar")} ✕</Button>
          </LayerCard.Secondary>
          <LayerCard.Primary className="flex flex-col gap-3">
            <Text size="sm"><b>{tr("Quando")}:</b> {fmtDt(open.at)} · <b>{tr("Quem")}:</b> {open.actor} · <b>{tr("Zona")}:</b> {open.zone_name || "—"}</Text>
            <Text size="sm"><b>{tr("Ação")}:</b> {ACTION_PT[open.action] || open.action} · <b>{tr("Alvo")}:</b> <Mono>{open.target}</Mono></Text>
            <Text size="sm"><b>{tr("Resultado")}:</b> {open.result === "ok" ? <Badge variant="success" appearance="dot">{tr("ok")}</Badge> : <span className="text-kumo-danger">{open.result}</span>}</Text>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div><Text size="xs" variant="secondary">{tr("Antes")}</Text><pre className="mt-1 max-h-64 overflow-auto rounded bg-kumo-surface-hover p-2 text-xs">{pretty(open.before)}</pre></div>
              <div><Text size="xs" variant="secondary">{tr("Depois")}</Text><pre className="mt-1 max-h-64 overflow-auto rounded bg-kumo-surface-hover p-2 text-xs">{pretty(open.after)}</pre></div>
            </div>
          </LayerCard.Primary>
        </LayerCard>
      )}
    </div>
  );
}

function AiSecretsCard({ secrets }: { secrets: ConfigData["aiSecrets"] }) {
  const rows: { provider: string; label: string; secret: string; configured: boolean }[] = [
    { provider: "anthropic", label: "Anthropic (Claude)", secret: "ANTHROPIC_API_KEY", configured: secrets.anthropic },
    { provider: "openai", label: "OpenAI", secret: "OPENAI_API_KEY", configured: secrets.openai },
    { provider: "gemini", label: "Google Gemini", secret: "GEMINI_API_KEY", configured: secrets.gemini },
  ];
  return (
    <LayerCard>
      <LayerCard.Secondary>{tr("Provedores pagos: status do secret")}</LayerCard.Secondary>
      <LayerCard.Primary className="flex flex-col gap-3">
        <Text variant="secondary" size="sm">{tr("Workers AI não precisa de secret (usa o binding [ai]). Para usar outro provedor acima, grave o secret correspondente e só então troque o \"Provedor de IA\".")}</Text>
        {rows.map((r) => (
          <div key={r.provider} className="flex flex-wrap items-center gap-2 border-b border-kumo-hairline pb-2 last:border-0 last:pb-0">
            <Text bold>{r.label}</Text>
            {r.configured ? <Badge variant="success" appearance="dot">{tr("secret gravado")}</Badge> : <Badge variant="outline">{tr("secret ausente")}</Badge>}
            <Mono className="text-xs text-kumo-secondary">npx wrangler secret put {r.secret}</Mono>
          </div>
        ))}
      </LayerCard.Primary>
    </LayerCard>
  );
}

export function PanelSettings() {
  const [tab, setTab] = useState("hunting");
  const [reload, setReload] = useState(0);
  const { data, error, loading } = useApi(() => api<ConfigData>("/api/config"), [reload]);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;
  const group = (g: Item["group"]) => data.items.filter((i) => i.group === g);
  const lockAccess = data.me.scope !== "all" ? tr("Só quem vê todas as zonas pode alterar o acesso.") : undefined;

  return (
    <div className="flex flex-col gap-5">
      <div>
        <Text variant="heading" size="lg" as="h1">{tr("Configurações do painel")}</Text>
        <Text variant="secondary" size="sm">{tr("Valores salvos aqui valem na hora (até 1 min) e têm prioridade sobre o wrangler.toml. Toda mudança vai para a auditoria.")}</Text>
      </div>
      <div className="overflow-x-auto">
        <Tabs variant="underline" value={tab} onValueChange={(v) => setTab(String(v))} tabs={[
          { value: "hunting", label: tr("Hunting e incidentes") }, { value: "dados", label: tr("Dados") },
          { value: "acesso", label: tr("Acesso") }, { value: "ia", label: tr("IA") }, { value: "alerts", label: tr("Alertas") }, { value: "appearance", label: tr("Aparência dos relatórios") }, { value: "write", label: tr("Edição na Cloudflare") }, { value: "approvals", label: tr("Aprovações") }, { value: "audit", label: tr("Auditoria") }, { value: "activity", label: tr("Atividade dos usuários") }, { value: "cfaudit", label: tr("Audit Cloudflare") },
        ]} />
      </div>
      {(tab === "hunting" || tab === "dados" || tab === "acesso" || tab === "ia") && (
        <LayerCard>
          <LayerCard.Primary className="flex flex-col gap-5">
            {group(tab).map((it) => <Field key={it.key} it={it} locked={tab === "acesso" ? lockAccess : undefined} onSaved={() => setReload((n) => n + 1)} />)}
          </LayerCard.Primary>
        </LayerCard>
      )}
      {tab === "ia" && <AiSecretsCard secrets={data.aiSecrets} />}
      {tab === "alerts" && <AlertsTab canEdit={data.me.scope === "all"} />}
      {tab === "appearance" && <Appearance canEdit={data.me.scope === "all"} />}
      {tab === "write" && <WriteStatus w={data.write} />}
      {tab === "approvals" && <Approvals />}
      {tab === "audit" && <Audit />}
      {tab === "activity" && <Activity canView={data.me.scope === "all"} />}
      {tab === "cfaudit" && <CfAudit />}
    </div>
  );
}
