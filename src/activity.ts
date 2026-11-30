// Registro de atividade dos usuários: quem entrou, que telas abriu, o que consultou, exportou e alterou.
// Não guarda corpo de requisição nem resposta; consultas repetidas em até 10 min viram uma linha só.

import type { Env } from "./env";
import type { Principal } from "./authz";
import { csvCell } from "./reports/index";

export type Kind = "sessao" | "tela" | "consulta" | "exportacao" | "alteracao" | "negado";
interface Hit { kind: Kind; action: string; target?: string; zone?: string }

const TELAS: Record<string, string> = {
  summary: "Visão geral", hunting: "Hunting", actions: "Ações e regras", sankey: "Grafo de ataque", advanced: "Recursos avançados", timeline: "Linha do tempo",
  geo: "Mapa-múndi", posture: "Postura", noc: "Login e NOC", "auth-abuse": "Abuso de autenticação", traffic: "Origem e desempenho", explore: "Explorador de eventos", graph: "Grafo de ataque",
};
const EXPORT_RE = /(\.csv|\/reports\/pdf|\/download|mitre\.layer)$/;

/** Troca ids e hashes do caminho por :id para não gravar dados soltos nas ações. */
const tmpl = (p: string) => p.replace(/\/[0-9a-f]{32}(?=\/|$)/gi, "/:id").replace(/\/\d+(?=\/|$)/g, "/:n");

export function classify(method: string, url: URL): Hit | null {
  const path = url.pathname;
  const parts = path.replace(/^\/api\/?/, "").split("/").filter(Boolean);
  if (parts[0] === "me" && method === "GET") return { kind: "sessao", action: "Acesso ao painel" };
  if (method !== "GET" && method !== "HEAD") return { kind: "alteracao", action: `${method} ${tmpl(path)}`, zone: parts[0] === "zones" ? parts[1] : undefined };
  if (EXPORT_RE.test(path)) return { kind: "exportacao", action: tmpl(path), zone: parts[0] === "zones" ? parts[1] : undefined };
  if (parts[0] === "ip" && parts[1]) return { kind: "consulta", action: "Investigação de IP", target: decodeURIComponent(parts[1]).slice(0, 60) };
  if (parts[0] === "zones" && parts[1] && parts[2] === "explore") return { kind: "consulta", action: "Explorador de eventos", zone: parts[1], target: url.search.slice(1, 200) };
  if (parts[0] === "zones" && parts[1] && TELAS[parts[2]]) return { kind: "tela", action: TELAS[parts[2]], zone: parts[1] };
  if (parts[0] === "incidents" && parts[1] && /^\d+$/.test(parts[1])) return { kind: "tela", action: "Incidente", target: `#${parts[1]}` };
  if (parts[0] === "incidents") return { kind: "tela", action: "Incidentes" };
  if (parts[0] === "audit") return { kind: "tela", action: "Auditoria" };
  if (parts[0] === "activity") return { kind: "tela", action: "Atividade dos usuários" };
  if (parts[0] === "soc" && parts[1]) return { kind: "tela", action: `SOC: ${parts[1]}` };
  return null;
}

const recent = new Map<string, number>();
const DEDUPE_MS = 10 * 60_000, SESSION_MS = 8 * 3600_000;

async function write(env: Env, who: Principal, req: Request, h: Hit, status: number) {
  const kind: Kind = status === 403 ? "negado" : h.kind;
  const key = `${who.email}|${kind}|${h.action}|${h.target ?? ""}|${h.zone ?? ""}`;
  const now = Date.now(), win = kind === "sessao" ? SESSION_MS : DEDUPE_MS;
  // alterações e exportações nunca são agrupadas: cada uma conta.
  if (kind !== "alteracao" && kind !== "exportacao" && kind !== "negado") {
    const last = recent.get(key);
    if (last && now - last < win) return;
    recent.set(key, now);
    if (recent.size > 2000) recent.clear();
  }
  await env.DB.prepare(
    "INSERT INTO activity_log (at,email,role,kind,action,target,zone_id,status,ip,country,ua) VALUES (?,?,?,?,?,?,?,?,?,?,?)")
    .bind(new Date(now).toISOString(), who.email, who.role, kind, h.action, h.target ?? null, h.zone ?? null, status,
      req.headers.get("CF-Connecting-IP"), req.headers.get("CF-IPCountry"), (req.headers.get("User-Agent") || "").slice(0, 160)).run();
}

/** Registra a requisição sem atrasar a resposta; falha de gravação nunca derruba o painel. */
export function logActivity(env: Env, ctx: ExecutionContext, who: Principal, req: Request, res: Response) {
  const h = classify(req.method, new URL(req.url));
  if (!h && res.status !== 403) return;
  ctx.waitUntil(write(env, who, req, h ?? { kind: "negado", action: `${req.method} ${tmpl(new URL(req.url).pathname)}` }, res.status)
    .catch((e) => console.error("atividade:", (e as Error).message)));
}

export async function pruneActivity(env: Env) {
  const days = Math.max(7, Number(env.ACTIVITY_RETENTION_DAYS) || 180);
  await env.DB.prepare("DELETE FROM activity_log WHERE at < ?").bind(new Date(Date.now() - days * 86400_000).toISOString()).run();
}

export async function activityUsers(env: Env, days: number) {
  const since = new Date(Date.now() - days * 86400_000).toISOString();
  return (await env.DB.prepare(
    `SELECT email, MAX(role) AS role, MAX(at) AS last_seen, MIN(at) AS first_seen,
            SUM(kind='sessao') AS sessions, SUM(kind='tela') AS views, SUM(kind='consulta') AS queries,
            SUM(kind='exportacao') AS exports, SUM(kind='alteracao') AS changes, SUM(kind='negado') AS denied,
            (SELECT country FROM activity_log b WHERE b.email = a.email ORDER BY at DESC LIMIT 1) AS country
       FROM activity_log a WHERE at >= ? GROUP BY email ORDER BY last_seen DESC LIMIT 200`).bind(since).all()).results;
}

export async function activityRows(env: Env, p: URLSearchParams, limit = 500) {
  const where = ["a.at >= ?"]; const args: unknown[] = [new Date(Date.now() - Math.min(Math.max(Number(p.get("days")) || 7, 1), 365) * 86400_000).toISOString()];
  const user = p.get("user"), kind = p.get("kind");
  if (user) { where.push("a.email = ?"); args.push(user.toLowerCase()); }
  if (kind) { where.push("a.kind = ?"); args.push(kind); }
  return (await env.DB.prepare(
    `SELECT a.*, z.name AS zone_name FROM activity_log a LEFT JOIN zones z ON z.id = a.zone_id
      WHERE ${where.join(" AND ")} ORDER BY a.at DESC LIMIT ${limit}`).bind(...args).all()).results;
}

export async function activityCsv(env: Env, p: URLSearchParams) {
  const rows = (await activityRows(env, p, 20000)) as any[];
  const head = ["quando", "usuario", "papel", "tipo", "acao", "alvo", "zona", "http", "ip", "pais"];
  const lines = [head.join(",")].concat(rows.map((r) => [r.at, r.email, r.role, r.kind, r.action, r.target, r.zone_name, r.status, r.ip, r.country].map(csvCell).join(",")));
  return lines.join("\r\n") + "\r\n";
}
