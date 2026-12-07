// Peças compartilhadas pelas edições na Cloudflare: catálogo, confirmação e diálogo de regra de IP.

import { findTrusted } from "../../shared/trusted";
import { useTrusted } from "./Trusted";
import { SimulateInline } from "./Soc";
import { useEffect, useState, type ReactNode } from "react";
import { Badge, Banner, Button, Dialog, Input, Select, Switch, Text, useKumoToastManager } from "@cloudflare/kumo";
import { PlusIcon, TrashIcon, WarningIcon } from "@phosphor-icons/react";
import { api, markFresh } from "./lib";
import { useAnalyst } from "./ui";
import { tr } from "./i18n";

export interface Catalog {
  enabled: boolean;
  separateToken: boolean;
  maxPerHour: number;
  ipModes: string[];
  ipTargets: string[];
  wafActions: string[];
  wafCreateActions: string[];
  wafFields: Record<string, { label: string; kind: "list" | "text" | "bool"; ops: string[]; needsName?: boolean; options?: string[] }>;
  skipProducts: string[];
  methods: string[];
  settings: Record<string, { label: string; values?: string[]; hsts?: true; risky?: string[] }>;
  hstsAges: number[];
}

let catalogCache: Promise<Catalog> | null = null;
export function useCatalog(): Catalog | null {
  const [c, setC] = useState<Catalog | null>(null);
  useEffect(() => {
    catalogCache ??= api<Catalog>("/api/write/catalog").catch((e) => { catalogCache = null; throw e; });
    catalogCache.then(setC).catch(() => {});
  }, []);
  return c;
}

/** true quando o usuário pode editar e a edição está ligada no Worker. */
export function useCanWrite() {
  const analyst = useAnalyst();
  const c = useCatalog();
  return { can: analyst && !!c?.enabled, catalog: c, analyst };
}

export const MODE_PT: Record<string, string> = {
  block: tr("Bloquear"), managed_challenge: tr("Desafio gerenciado"), js_challenge: tr("Desafio JS"), challenge: tr("Desafio interativo"),
  whitelist: "Permitir (allowlist)", log: tr("Só registrar (log)"),
};
export const TARGET_PT: Record<string, string> = { ip: "IP", ip_range: tr("Faixa de IP"), asn: "ASN", country: tr("País") };

/** Chama a API de escrita, força dados frescos e avisa por toast. */
export function useWrite() {
  const toasts = useKumoToastManager();
  return async (path: string, method: "POST" | "PATCH" | "PUT" | "DELETE", body?: unknown) => {
    const r = await api<{ message?: string; pending?: boolean }>(path, {
      method, body: body === undefined ? undefined : JSON.stringify(body), headers: { "Content-Type": "application/json" },
    });
    markFresh();
    toasts.add({ title: r.pending ? tr("Aguardando aprovação") : tr("Alteração aplicada"), description: r.message || "Feito." });
    return r;
  };
}

/** Diálogo de confirmação com antes → depois. */
export function Confirm({ open, onOpenChange, title, children, confirmLabel = tr("Aplicar"), danger, wide, onConfirm }: {
  open: boolean; onOpenChange: (o: boolean) => void; title: string; children: ReactNode;
  confirmLabel?: string; danger?: boolean; wide?: boolean; onConfirm: () => Promise<unknown>;
}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  useEffect(() => { if (open) setErr(undefined); }, [open]);
  return (
    <Dialog.Root open={open} onOpenChange={(o) => !busy && onOpenChange(o)}>
      <Dialog size={wide ? "xl" : "base"} className="p-6">
        <Dialog.Title className="text-lg font-semibold">{title}</Dialog.Title>
        <div className="mt-3 flex flex-col gap-3 text-sm">{children}</div>
        <Text variant="secondary" size="xs">{tr("A alteração vai direto para a Cloudflare e fica registrada na auditoria.")}</Text>
        {err && <div className="mt-3"><Banner variant="error" icon={<WarningIcon weight="fill" />} title={tr("Não aplicado")} description={err} /></div>}
        <div className="mt-5 flex justify-end gap-2">
          <Dialog.Close render={(p) => <Button {...p} variant="secondary" disabled={busy}>{tr("Cancelar")}</Button>} />
          <Button variant={danger ? "destructive" : "primary"} loading={busy} onClick={async () => {
            setBusy(true); setErr(undefined);
            try { await onConfirm(); onOpenChange(false); } catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
          }}>{confirmLabel}</Button>
        </div>
      </Dialog>
    </Dialog.Root>
  );
}

export function Change({ label, from, to }: { label: string; from: ReactNode; to: ReactNode }) {
  return (
    <div className="grid grid-cols-[110px_minmax(0,1fr)] gap-x-3 gap-y-1">
      <Text variant="secondary" size="sm">{label}</Text>
      <div className="flex flex-wrap items-center gap-2 font-mono text-[13px]">
        <span className="text-kumo-subtle line-through">{from}</span><span>→</span><span className="font-semibold">{to}</span>
      </div>
    </div>
  );
}

/** Nova IP Access Rule (também usada a partir de incidentes e da investigação de IP). */
export function IpRuleDialog({ open, onOpenChange, zoneId, zoneName, initial, incidentId, onDone }: {
  open: boolean; onOpenChange: (o: boolean) => void; zoneId: string; zoneName?: string;
  initial?: { target?: string; value?: string; mode?: string; notes?: string }; incidentId?: number; onDone?: () => void;
}) {
  const write = useWrite();
  const c = useCatalog();
  const trustedList = useTrusted();
  const [mode, setMode] = useState("block");
  const [target, setTarget] = useState("ip");
  const [value, setValue] = useState("");
  const [notes, setNotes] = useState("");
  const [hours, setHours] = useState("24");
  const [simulated, setSimulated] = useState(false); // o resultado da simulação não cabe em 288 px
  useEffect(() => {
    if (!open) return;
    setMode(initial?.mode || "block"); setTarget(initial?.target || "ip");
    setValue(initial?.value || ""); setNotes(initial?.notes || ""); setHours("24"); setSimulated(false);
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  const modes = Object.fromEntries((c?.ipModes || ["block"]).map((m) => [m, MODE_PT[m] || m]));
  const targets = Object.fromEntries((c?.ipTargets || ["ip"]).map((t) => [t, TARGET_PT[t] || t]));
  const ph: Record<string, string> = { ip: "203.0.113.10", ip_range: "203.0.113.0/24", asn: "AS64500", country: "CN" };
  return (
    <Confirm open={open} onOpenChange={onOpenChange} title={tr("Nova regra de IP{0}", [zoneName ? ` em ${zoneName}` : ""])}
      confirmLabel={MODE_PT[mode] || tr("Criar")} danger={mode === "block"} wide={simulated}
      onConfirm={async () => {
        await write(`/api/zones/${zoneId}/write/ip-rules`, "POST", {
          mode, target, value, notes, expires_hours: hours === "0" ? null : Number(hours), incident_id: incidentId,
        });
        onDone?.();
      }}>
      <div className="grid grid-cols-2 gap-3">
        <Select label={tr("Ação")} value={mode} onValueChange={(v) => setMode(String(v))} items={modes} />
        <Select label={tr("Alvo")} value={target} onValueChange={(v) => setTarget(String(v))} items={targets} />
      </div>
      <Input label={tr("Valor")} value={value} placeholder={ph[target]} onChange={(e) => setValue(e.target.value)} />
      <Select label={tr("Validade")} value={hours} onValueChange={(v) => setHours(String(v))}
        items={{ "1": "1 hora", "24": tr("24 horas"), "168": tr("7 dias"), "720": tr("30 dias"), "2160": tr("90 dias"), "0": tr("Sem validade") }} />
      <Input label={tr("Nota")} value={notes} placeholder={tr("Motivo, ticket, incidente…")} onChange={(e) => setNotes(e.target.value)} />
      {mode !== "whitelist" && findTrusted(trustedList, target === "asn" ? null : value.split("/")[0], target === "asn" ? value : null) && (
        <Banner variant="alert" icon={<WarningIcon weight="fill" />} title={tr("Origem do inventário confiável")} description={tr("Este valor faz parte do inventário confiável. O servidor vai recusar o bloqueio.")} />
      )}
      <SimulateInline zoneId={zoneId} field={target === "ip_range" ? "ip" : target} value={value} onResult={() => setSimulated(true)} />
      {target === "country" && mode === "block" && (
        <Banner variant="alert" icon={<WarningIcon weight="fill" />} title={tr("Bloqueio de país inteiro")}
          description={tr("Confirme que nenhum usuário legítimo acessa o site a partir desse país.")} />
      )}
    </Confirm>
  );
}

const OP_PT: Record<string, string> = {
  in: tr("está em"), not_in: tr("não está em"), eq: tr("é igual a"), ne: tr("é diferente de"), contains: tr("contém"), not_contains: tr("não contém"),
  starts_with: tr("começa com"), ends_with: tr("termina com"), is: "é",
};
const FIELD_HINT: Record<string, string> = {
  country: tr("CN, RU (separe por vírgula)"), continent: tr("AF, AN, AS, EU, NA, OC, SA, T1"), asn: "AS64500, AS64501", ip: "203.0.113.10, 198.51.100.0/24",
  path: "/admin, /wp-login.php", full_uri: "https://app.exemplo.com/admin", query: "debug=1", user_agent: "curl, python-requests",
  referer: "exemplo.net", header: tr("valor do cabeçalho"), cookie: tr("valor do cookie"), method: "POST, PUT", host: "app.exemplo.com", http_version: "HTTP/1.1, HTTP/2",
};
const SKIP_PT: Record<string, string> = {
  bic: tr("Verificação de integridade do navegador"), hot: tr("Proteção contra hotlink"), rateLimit: "Rate limiting",
  securityLevel: tr("Nível de segurança"), uaBlock: tr("Bloqueio por User-Agent"), zoneLockdown: "Zone Lockdown",
};
interface Cond { field: string; op: string; text: string; name: string; join: "and" | "or" }
const cond = (field: string, op: string, text = "", join: "and" | "or" = "and"): Cond => ({ field, op, text, name: "", join });

/** Modelos de regra (como os da Cloudflare): preenchem condições, ação e descrição para o usuário ajustar. */
const TEMPLATES: Record<string, { label: string; action: string; description: string; conds: Cond[] }> = {
  none: { label: tr("Em branco"), action: "managed_challenge", description: "", conds: [cond("country", "in")] },
  geography: { label: tr("Baseada em geografia (ASN, país ou continente)"), action: "block", description: tr("Bloqueio geográfico"),
    conds: [cond("asn", "in"), cond("country", "in", "", "or"), cond("continent", "in", "", "or")] },
  login: { label: tr("Proteger login e administração fora do país"), action: "managed_challenge", description: tr("Desafio em login/admin fora do Brasil"),
    conds: [cond("path", "starts_with", "/admin, /wp-login.php"), cond("country", "not_in", "BR")] },
  scrapers: { label: tr("Ferramentas de scraping (User-Agent)"), action: "managed_challenge", description: tr("Desafio para ferramentas automatizadas"),
    conds: [cond("user_agent", "contains", "curl, python-requests, scrapy"), cond("path", "starts_with", "/")] },
  nohttps: { label: tr("Tráfego sem HTTPS"), action: "block", description: tr("Bloqueio de tráfego sem HTTPS"),
    conds: [cond("ssl", "is", tr("não")), cond("host", "in")] },
  // Host é preenchido com o hostname atual do navegador ao aplicar o modelo (ver applyTpl). IP e ASN
  // ficam em branco para o usuário completar — sugestões em "Últimos logins" (Rules.tsx). Ação padrão é
  // desafio gerenciado (não bloqueio): quem não está na lista recebe um captcha em vez de ficar trancado
  // de fora se o IP mudar, e isso permite o painel ir confiando sozinho no IP de quem loga (ver
  // src/panelTrust.ts) — a descrição carrega uma marca fixa que a automação usa para achar esta regra.
  panel_lockdown: { label: tr("Bloquear este painel (só IP/ASN de confiança)"), action: "managed_challenge", description: tr("Auto-confiança do painel — IP/ASN atualizado a cada login"),
    conds: [cond("host", "in"), cond("ip", "not_in", "", "and"), cond("asn", "not_in", "", "and")] },
};

interface Preview { expression: string; api: { method: string; path: string; body: unknown } }

/** Nova regra personalizada do WAF, montada por campos (nunca texto livre) com pré-visualização da expressão. */
export function WafRuleDialog({ open, onOpenChange, zoneId, zoneName, initial, onDone }: {
  open: boolean; onOpenChange: (o: boolean) => void; zoneId: string; zoneName?: string;
  initial?: { field?: string; text?: string; action?: string; description?: string }; onDone?: () => void;
}) {
  const write = useWrite();
  const c = useCatalog();
  const [tpl, setTpl] = useState("none");
  const [action, setAction] = useState("managed_challenge");
  const [desc, setDesc] = useState("");
  const [position, setPosition] = useState("last");
  const [enabled, setEnabled] = useState(true);
  const [skipCurrent, setSkipCurrent] = useState(true);
  const [skipProducts, setSkipProducts] = useState<string[]>([]);
  const [conds, setConds] = useState<Cond[]>([cond("country", "in")]);
  const [prev, setPrev] = useState<{ data?: Preview; error?: string }>({});
  useEffect(() => {
    if (!open) return;
    setTpl("none"); setAction(initial?.action || "managed_challenge"); setDesc(initial?.description || ""); setPosition("last"); setEnabled(true);
    setSkipCurrent(true); setSkipProducts([]);
    setConds([cond(initial?.field || "country", initial?.field === "path" ? "starts_with" : "in", initial?.text || "")]);
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  const fields = c?.wafFields || {};
  const set = (i: number, p: Partial<Cond>) => setConds((l) => l.map((x, j) => (j === i ? { ...x, ...p } : x)));
  const actions = Object.fromEntries((c?.wafCreateActions || ["block"]).map((a) => [a, a === "skip" ? "Ignorar" : MODE_PT[a] || a]));
  const split = (t: string) => t.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
  const body = () => ({
    action, description: desc, position, enabled,
    conditions: conds.map((x, i) => ({ field: x.field, op: x.op, name: x.name || undefined, join: i === 0 ? undefined : x.join,
      values: fields[x.field]?.kind === "text" ? x.text.split(",").map((t) => t.trim()).filter(Boolean) : fields[x.field]?.kind === "bool" ? [x.text === "não" ? "não" : "sim"] : split(x.text) })),
    ...(action === "skip" ? { skip: { current: skipCurrent, products: skipProducts } } : {}),
  });
  const bodyKey = JSON.stringify(body());

  // Pré-visualização da expressão e da chamada à API, sem gravar nada.
  useEffect(() => {
    if (!open || !c) return;
    const t = setTimeout(() => {
      api<Preview>(`/api/zones/${zoneId}/write/waf-rules/preview`, { method: "POST", body: bodyKey, headers: { "Content-Type": "application/json" } })
        .then((data) => setPrev({ data })).catch((e: Error) => setPrev({ error: e.message }));
    }, 400);
    return () => clearTimeout(t);
  }, [bodyKey, open, zoneId, !!c]); // eslint-disable-line react-hooks/exhaustive-deps

  const applyTpl = (k: string) => {
    setTpl(k); const t = TEMPLATES[k];
    setAction(t.action); setDesc(t.description);
    setConds(t.conds.map((x, i) => (k === "panel_lockdown" && i === 0 ? { ...x, text: window.location.hostname } : { ...x })));
  };

  return (
    <Confirm open={open} onOpenChange={onOpenChange} title={tr("Nova regra do WAF{0}", [zoneName ? ` em ${zoneName}` : ""])}
      confirmLabel={enabled ? tr("Criar e ativar") : tr("Criar desabilitada")} danger={action === "block" && enabled} wide
      onConfirm={() => write(`/api/zones/${zoneId}/write/waf-rules`, "POST", body()).then(() => onDone?.())}>
      <div className="grid grid-cols-2 gap-3">
        <Select label={tr("Modelo")} value={tpl} onValueChange={(v) => applyTpl(String(v))}
          items={Object.fromEntries(Object.entries(TEMPLATES).map(([k, v]) => [k, v.label]))} />
        <Input label={tr("Nome da regra")} value={desc} placeholder={tr("Ex.: desafio no /admin fora do Brasil")} onChange={(e) => setDesc(e.target.value)} />
      </div>
      <div className="flex flex-col gap-2">
        <Text variant="secondary" size="sm">{tr("Quando as solicitações recebidas coincidirem com:")}</Text>
        {conds.map((x, i) => {
          const def = fields[x.field];
          return (
            <div key={i} className="flex flex-col gap-1">
              {i > 0 && (
                <div className="w-24">
                  <Select className="w-full" aria-label={tr("Ligação com a condição anterior")} size="sm" value={x.join}
                    items={{ and: "E", or: "Ou" }} onValueChange={(v) => set(i, { join: String(v) as "and" | "or" })} />
                </div>
              )}
              <div className="grid grid-cols-[168px_152px_minmax(0,1fr)_2rem] items-end gap-2 [&>*]:min-w-0">
                <Select className="w-full" label={i === 0 ? "Campo" : undefined} aria-label={tr("Campo")} value={x.field}
                  items={Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, v.label]))}
                  onValueChange={(v) => { const f = fields[String(v)]; set(i, { field: String(v), op: f?.ops[0] || "in", text: f?.kind === "bool" ? "sim" : "", name: "" }); }} />
                <Select className="w-full" label={i === 0 ? "Operador" : undefined} aria-label={tr("Operador")} value={x.op}
                  items={Object.fromEntries((def?.ops || ["in"]).map((o) => [o, OP_PT[o] || o]))}
                  onValueChange={(v) => set(i, { op: String(v) })} />
                {def?.kind === "bool" ? (
                  <Select className="w-full" label={i === 0 ? tr("Valor") : undefined} aria-label={tr("Valor")} value={x.text === "não" ? "não" : "sim"}
                    items={{ sim: tr("Sim"), não: tr("Não") }} onValueChange={(v) => set(i, { text: String(v) })} />
                ) : (
                  <div className="flex w-full min-w-0 gap-2 [&>*:last-child]:flex-1">
                    {def?.needsName && <Input className="w-32" label={i === 0 ? tr("Nome") : undefined} aria-label={tr("Nome")} value={x.name} placeholder={tr("x-api-key")} onChange={(e) => set(i, { name: e.target.value })} />}
                    <Input className="w-full" label={i === 0 ? tr("Valores") : undefined} aria-label={tr("Valores")} value={x.text} placeholder={FIELD_HINT[x.field]}
                      onChange={(e) => set(i, { text: e.target.value })} />
                  </div>
                )}
                <Button size="sm" variant="ghost" shape="square" aria-label={tr("Remover condição")} disabled={conds.length === 1}
                  icon={<TrashIcon />} onClick={() => setConds((l) => l.filter((_, j) => j !== i))} />
              </div>
            </div>
          );
        })}
        {conds.length < 10 && (
          <div className="flex gap-2">
            <Button size="xs" variant="ghost" icon={<PlusIcon />} onClick={() => setConds((l) => [...l, cond("path", "starts_with")])}>{tr("Adicionar condição (E)")}</Button>
            <Button size="xs" variant="ghost" icon={<PlusIcon />} onClick={() => setConds((l) => [...l, cond("country", "in", "", "or")])}>{tr("Adicionar grupo (Ou)")}</Button>
          </div>
        )}
        <Text variant="secondary" size="xs">{tr("Vários valores no mesmo campo valem como \"ou\". Entre condições, E tem prioridade sobre Ou.")}</Text>
      </div>

      <div className="flex flex-col gap-1">
        <Text variant="secondary" size="sm">{tr("Exibição da expressão")}</Text>
        {prev.error ? (
          <Banner variant="alert" icon={<WarningIcon weight="fill" />} title={tr("Ajuste a regra")} description={prev.error} />
        ) : (
          <pre className="max-h-32 overflow-auto whitespace-pre-wrap break-words rounded-md bg-kumo-recessed px-3 py-2 font-mono text-xs">{prev.data?.expression ?? "…"}</pre>
        )}
        {prev.data && (
          <details className="text-xs">
            <summary className="cursor-pointer text-kumo-subtle">{tr("Chamada à API que será usada")}</summary>
            <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-words rounded-md bg-kumo-recessed px-3 py-2 font-mono">
              {`${prev.data.api.method} ${prev.data.api.path}\n${JSON.stringify(prev.data.api.body, null, 2)}`}
            </pre>
          </details>
        )}
      </div>

      <div className="grid grid-cols-2 gap-3">
        <Select label={tr("Então, aja")} value={action} onValueChange={(v) => setAction(String(v))} items={actions} />
        <Select label={tr("Ordem de execução")} value={position} onValueChange={(v) => setPosition(String(v))}
          items={{ last: tr("Última (depois das existentes)"), first: tr("Primeira (antes das existentes)") }} />
      </div>
      {action === "skip" && (
        <div className="flex flex-col gap-2 rounded-md border border-kumo-hairline p-3">
          <Text variant="secondary" size="sm">{tr("O que ignorar quando a regra coincidir")}</Text>
          <Switch size="sm" label={tr("As demais regras personalizadas")} controlFirst checked={skipCurrent} onCheckedChange={setSkipCurrent} />
          {(c?.skipProducts || []).map((p) => (
            <Switch key={p} size="sm" label={SKIP_PT[p] || p} controlFirst checked={skipProducts.includes(p)}
              onCheckedChange={(on) => setSkipProducts((l) => (on ? [...l, p] : l.filter((x) => x !== p)))} />
          ))}
          <Text variant="secondary" size="xs">{tr("Ignorar abre uma exceção de segurança: restrinja bem as condições (IP ou caminho específicos).")}</Text>
        </div>
      )}
      <Switch size="sm" label={enabled ? "Status: ativa" : tr("Status: desabilitada (criada sem valer)")} controlFirst checked={enabled} onCheckedChange={setEnabled} />
      {action === "block" && (
        <Banner variant="alert" icon={<WarningIcon weight="fill" />} title={tr("Bloqueio")}
          description={tr("Prefira desafio gerenciado primeiro: ele barra bots e deixa pessoas legítimas passarem. Se tiver dúvida, crie desabilitada e ative depois.")} />
      )}
      <Text variant="secondary" size="xs">{tr("A zona Free tem poucas regras personalizadas. Se o limite acabou, a Cloudflare recusa e o erro aparece aqui.")}</Text>
    </Confirm>
  );
}

/** Aviso padrão quando a edição está desligada ou o usuário é leitor. */
export function WriteHint() {
  const { can, catalog, analyst } = useCanWrite();
  if (can || !catalog) return null;
  return (
    <Text variant="secondary" size="xs">
      {!analyst ? tr("Somente leitura: seu perfil não permite alterações.") :
        tr("Edição na Cloudflare desligada (ALLOW_WRITE no wrangler.toml). Veja Configurações do painel → Edição na Cloudflare.")}
    </Text>
  );
}

interface PlanRow { ip: string; status: "ok" | "exists" | "trusted" | "invalid"; reason?: string }
const PLAN_LABEL: Record<PlanRow["status"], string> = { ok: tr("Será bloqueado"), exists: tr("Já bloqueado"), trusted: tr("Confiável (recusado)"), invalid: tr("Inválido") };

/** Bloqueia de uma vez os IPs de um incidente: mostra a prévia (o que será criado, o que já existe, o que é confiável) antes de confirmar. */
export function BulkBlockDialog({ open, onOpenChange, zoneId, zoneName, ips, incidentId, onDone }: {
  open: boolean; onOpenChange: (o: boolean) => void; zoneId: string; zoneName?: string; ips: string[]; incidentId: number; onDone?: () => void;
}) {
  const write = useWrite();
  const [plan, setPlan] = useState<PlanRow[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [hours, setHours] = useState("24");
  useEffect(() => {
    if (!open) return;
    setPlan(null); setErr(null); setHours("24");
    api<{ plan: PlanRow[] }>(`/api/zones/${zoneId}/write/ip-rules-bulk`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ips, dry_run: true }),
    }).then((r) => setPlan(r.plan)).catch((e) => setErr((e as Error).message));
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  const ok = plan?.filter((p) => p.status === "ok").length ?? 0;
  return (
    <Confirm open={open} onOpenChange={onOpenChange} wide danger confirmLabel={tr("Bloquear {0} IP(s)", [ok])}
      title={tr("Bloquear os IPs do incidente #{0}{1}", [incidentId, zoneName ? ` · ${zoneName}` : ""])}
      onConfirm={async () => {
        if (!ok) throw new Error(tr("Nenhum IP elegível para bloquear."));
        await write(`/api/zones/${zoneId}/write/ip-rules-bulk`, "POST", {
          ips, mode: "block", notes: `Incidente #${incidentId}`, incident_id: incidentId, expires_hours: hours === "0" ? null : Number(hours),
        });
        onDone?.();
      }}>
      {err && <Banner variant="alert" icon={<WarningIcon weight="fill" />} title={tr("Não foi possível montar a prévia")} description={err} />}
      {!plan && !err && <Text variant="secondary" size="sm">{tr("Montando a prévia…")}</Text>}
      {plan && (
        <div className="max-h-64 overflow-y-auto rounded border border-kumo-hairline">
          {plan.map((p) => (
            <div key={p.ip} className="flex items-center gap-3 border-b border-kumo-hairline px-3 py-1.5 last:border-b-0">
              <span className="font-mono">{p.ip}</span>
              <Badge variant={p.status === "ok" ? "red" : p.status === "invalid" ? "orange" : "neutral"}>{PLAN_LABEL[p.status]}</Badge>
              {p.reason && p.status !== "ok" && <span className="truncate text-xs text-kumo-subtle" title={p.reason}>{p.reason}</span>}
            </div>
          ))}
        </div>
      )}
      <Select label={tr("Validade")} value={hours} onValueChange={(v) => setHours(String(v))}
        items={{ "1": "1 hora", "24": tr("24 horas"), "168": tr("7 dias"), "720": tr("30 dias"), "0": tr("Sem validade") }} />
    </Confirm>
  );
}
