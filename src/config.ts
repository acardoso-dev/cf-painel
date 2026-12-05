// Configurações editáveis pelo menu "Configurações do painel".
// O valor salvo no D1 (panel_config) tem prioridade sobre o do wrangler.toml; apagar volta ao do wrangler.

import { notifyAudit } from "./alerts";
import type { Env } from "./env";
import { Forbidden, type Principal } from "./authz";
import { tr } from "./i18n";

const IP_RE = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{2,39})$/;

type Kind = "list-ip" | "int" | "entries" | "json-acl" | "enum" | "text";

export interface ConfigDef {
  key: keyof Env & string;
  label: string;
  help: string;
  kind: Kind;
  min?: number;
  max?: number;
  /** Só para kind "enum": valores aceitos. */
  options?: string[];
  def: string;
  group: "hunting" | "dados" | "acesso" | "ia";
}

export const CONFIG_DEFS: ConfigDef[] = [
  { key: "INCIDENT_MIN_EVENTS", group: "hunting", kind: "int", min: 5, max: 10000, def: "50",
    label: tr("Eventos mínimos para incidente por volume"),
    help: tr("Quantos eventos um IP sem sinal de ataque precisa gerar para virar incidente.") },
  { key: "RETENTION_DAYS", group: "dados", kind: "int", min: 7, max: 365, def: "90",
    label: tr("Retenção dos eventos (dias)"),
    help: tr("Eventos mais antigos são apagados na limpeza de hora em hora. Eles têm IP e user-agent de visitantes (dados pessoais).") },
  { key: "ANALYSTS", group: "acesso", kind: "entries", def: "",
    label: tr("Analistas"),
    help: tr("Quem pode alterar: e-mail, @dominio.com ou group:<grupo do IdP>. Um por linha. Vazio = todos os usuários do Access, só se a edição (ALLOW_WRITE) estiver desligada; com a edição ligada, vazio deixa todos como leitores.") },
  { key: "ZONE_ACL", group: "acesso", kind: "json-acl", def: "",
    label: tr("Zonas por usuário ou grupo"),
    help: tr("JSON. Ex.: {\"group:soc\": [\"*\"], \"ana@empresa.com\": [\"exemplo.com\"]}. Vazio = todos veem todas as zonas.") },
  { key: "AI_PROVIDER", group: "ia", kind: "enum", def: "workers-ai", options: ["workers-ai", "anthropic", "openai", "gemini"],
    label: tr("Provedor de IA"),
    help: tr("Workers AI é grátis até a franquia diária. Os outros são pagos e exigem o secret da respectiva API (Configurações do painel → IA mostra se já está gravado).") },
  { key: "AI_MODEL", group: "ia", kind: "text", def: "", max: 200,
    label: tr("Modelo de IA"),
    help: tr("Nome exato do modelo no provedor escolhido. Vazio usa o padrão sugerido: Workers AI @cf/meta/llama-3.1-8b-instruct-fp8-fast · Anthropic claude-haiku-4-5 · OpenAI gpt-4o-mini · Gemini gemini-2.0-flash.") },
];

const defOf = (k: string) => CONFIG_DEFS.find((d) => d.key === k);

// Cache por isolate: uma leitura do D1 por minuto, no máximo.
let cache: { at: number; rows: Map<string, { value: string; updated_at: string; updated_by: string }> } | null = null;
const TTL = 60_000;

async function loadRows(env: Env, force = false) {
  if (!force && cache && Date.now() - cache.at < TTL) return cache.rows;
  const rows = new Map<string, { value: string; updated_at: string; updated_by: string }>();
  try {
    const r = await env.DB.prepare("SELECT key, value, updated_at, updated_by FROM panel_config").all<any>();
    for (const x of r.results) rows.set(x.key, { value: x.value, updated_at: x.updated_at, updated_by: x.updated_by });
  } catch { /* migração 0005 ainda não aplicada: usa só o wrangler.toml */ }
  cache = { at: Date.now(), rows };
  return rows;
}

/** env efetivo: valores do painel por cima dos do wrangler.toml. */
export async function withConfig(env: Env): Promise<Env> {
  const rows = await loadRows(env);
  if (!rows.size) return env;
  const out: Env = { ...env };
  for (const [k, v] of rows) if (defOf(k)) (out as any)[k] = v.value;
  return out;
}

export async function listConfig(env: Env, raw: Env) {
  const rows = await loadRows(env, true);
  return CONFIG_DEFS.map((d) => {
    const o = rows.get(d.key);
    const wr = (raw as any)[d.key] as string | undefined;
    return {
      ...d,
      value: o ? o.value : (wr ?? d.def),
      source: o ? "painel" : wr !== undefined && wr !== "" ? "wrangler" : "padrão",
      updated_at: o?.updated_at ?? null,
      updated_by: o?.updated_by ?? null,
    };
  });
}

const splitList = (v: string) => v.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);

/** Valida e normaliza. Lança erro 400 com mensagem clara. */
export function normalize(def: ConfigDef, input: unknown, who: Principal): string {
  const bad = (m: string) => Object.assign(new Error(m), { status: 400 });
  const v = String(input ?? "").trim();
  if (v.length > 20_000) throw bad("Valor grande demais.");
  switch (def.kind) {
    case "enum": {
      if (v && !(def.options ?? []).includes(v)) throw bad(tr("Use um dos valores: {0}.", [(def.options ?? []).join(", ")]));
      return v || def.def;
    }
    case "text": {
      if (v.length > (def.max ?? 200)) throw bad(tr("Use até {0} caracteres.", [def.max ?? 200]));
      if (v && !/^[\w./:@-]+$/.test(v)) throw bad(tr("Use só letras, números e . / : @ - _."));
      return v;
    }
    case "int": {
      const n = Number(v);
      if (!Number.isInteger(n) || n < (def.min ?? 0) || n > (def.max ?? 1e9)) throw bad(tr("Use um número inteiro entre {0} e {1}.", [def.min, def.max]));
      return String(n);
    }
    case "list-ip": {
      const items = [...new Set(splitList(v))];
      const wrong = items.filter((x) => !IP_RE.test(x));
      if (wrong.length) throw bad(tr("IP inválido: {0}. Use IPs exatos (sem faixa).", [wrong.slice(0, 3).join(", ")]));
      if (items.length > 500) throw bad(tr("Máximo de 500 IPs."));
      return items.join(",");
    }
    case "entries": {
      const items = [...new Set(splitList(v).map((s) => s.toLowerCase()))];
      const wrong = items.filter((x) => !(x.startsWith("group:") ? x.length > 6 : /^@?[^\s@]*@?[^\s@]+\.[^\s@]+$/.test(x)));
      if (wrong.length) throw bad(tr("Entrada inválida: {0}.", [wrong.slice(0, 3).join(", ")]));
      // Proteção contra se trancar fora: quem salva precisa continuar analista.
      const me = who.email.toLowerCase();
      if (items.length && !items.some((e) => e === me || (e.startsWith("@") && me.endsWith(e)) ||
        (e.startsWith("group:") && who.groups.includes(e.slice(6))))) {
        throw bad(tr("A lista precisa incluir você (seu e-mail, domínio ou grupo), senão ninguém mais conseguiria editar."));
      }
      return items.join(",");
    }
    case "json-acl": {
      if (!v) return "";
      let o: unknown;
      try { o = JSON.parse(v); } catch { throw bad(tr("JSON inválido.")); }
      if (!o || typeof o !== "object" || Array.isArray(o)) throw bad(tr("Use um objeto: {\"quem\": [\"zona\", ...]}."));
      for (const [k, arr] of Object.entries(o as Record<string, unknown>)) {
        if (!Array.isArray(arr) || arr.some((z) => typeof z !== "string")) throw bad(tr("\"{0}\" precisa ser uma lista de domínios.", [k]));
      }
      return JSON.stringify(o);
    }
  }
}

export async function saveConfig(env: Env, who: Principal, key: string, value: unknown) {
  const def = defOf(key);
  if (!def) throw Object.assign(new Error(tr("Configuração desconhecida.")), { status: 400 });
  if (def.group === "acesso" && who.zoneNames !== null) throw new Forbidden(tr("Só quem vê todas as zonas pode alterar o acesso."));
  const before = (await loadRows(env, true)).get(key)?.value ?? null;
  const v = normalize(def, value, who);
  const now = new Date().toISOString();
  await env.DB.batch([
    env.DB.prepare(`INSERT INTO panel_config (key, value, updated_at, updated_by) VALUES (?,?,?,?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`)
      .bind(key, v, now, who.email),
    env.DB.prepare("INSERT INTO audit_log (at, actor, action, target, before, after, result) VALUES (?,?,?,?,?,?,?)")
      .bind(now, who.email, "config.update", key, JSON.stringify(before), JSON.stringify(v), "ok"),
  ]);
  cache = null;
  await notifyAudit(env, who.email, null, "config.update", key, "ok", { before, after: v });
  return { ok: true, value: v };
}

export async function resetConfig(env: Env, who: Principal, key: string) {
  const def = defOf(key);
  if (!def) throw Object.assign(new Error(tr("Configuração desconhecida.")), { status: 400 });
  if (def.group === "acesso" && who.zoneNames !== null) throw new Forbidden(tr("Só quem vê todas as zonas pode alterar o acesso."));
  const before = (await loadRows(env, true)).get(key)?.value ?? null;
  const now = new Date().toISOString();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM panel_config WHERE key = ?").bind(key),
    env.DB.prepare("INSERT INTO audit_log (at, actor, action, target, before, after, result) VALUES (?,?,?,?,?,?,?)")
      .bind(now, who.email, "config.reset", key, JSON.stringify(before), JSON.stringify(null), "ok"),
  ]);
  cache = null;
  await notifyAudit(env, who.email, null, "config.reset", key, "ok", { before, after: null });
  return { ok: true };
}
