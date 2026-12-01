// Autenticação de e-mail do domínio (SPF, DMARC, DKIM), lida dos registros DNS que o painel já guarda.
// Função pura: sem rede e sem consulta recursiva (include/redirect do SPF não são seguidos).

export interface DnsRec { type: string; name: string; content: string }
export type Level = "ok" | "warn" | "bad" | "none";
export interface MailAuth {
  spf: { level: Level; record: string | null; policy: string | null; issues: string[] };
  dmarc: { level: Level; record: string | null; policy: string | null; subPolicy: string | null; pct: number | null; rua: string[]; issues: string[] };
  dkim: { level: Level; selectors: string[] };
  mx: { count: number; hosts: string[] };
  score: number; // 0..100
}

const unq = (s: string) => s.trim().replace(/^"|"$/g, "").replace(/"\s*"/g, "");

export function analyzeMailAuth(records: DnsRec[], zone: string): MailAuth {
  const z = zone.toLowerCase();
  const txt = records.filter((r) => r.type === "TXT").map((r) => ({ name: r.name.toLowerCase(), v: unq(r.content) }));

  // SPF: TXT na raiz do domínio começando com v=spf1
  const spfs = txt.filter((t) => t.name === z && /^v=spf1(\s|$)/i.test(t.v));
  const spfIssues: string[] = [];
  let spfLevel: Level = "none", spfPolicy: string | null = null;
  if (spfs.length) {
    const v = spfs[0].v.toLowerCase();
    const all = v.match(/\s([+\-~?]?)all\b/);
    spfPolicy = all ? `${all[1] || "+"}all` : null;
    if (spfs.length > 1) spfIssues.push("Mais de um registro SPF (inválido: o receptor ignora todos).");
    if (!all) spfIssues.push("Sem mecanismo 'all' no final.");
    else if (spfPolicy === "+all" || spfPolicy === "?all") spfIssues.push("Política permissiva: qualquer servidor pode enviar como este domínio.");
    else if (spfPolicy === "~all") spfIssues.push("Softfail (~all): aceitável, mas '-all' é mais rígido.");
    const lookups = (v.match(/\b(include:|a\b|mx\b|ptr\b|exists:|redirect=)/g) || []).length;
    if (lookups > 10) spfIssues.push(`Pode passar do limite de 10 consultas DNS do SPF (${lookups} mecanismos).`);
    if (/\bptr\b/.test(v)) spfIssues.push("Usa 'ptr', desencorajado pela RFC 7208.");
    spfLevel = spfs.length > 1 || spfPolicy === "+all" || spfPolicy === "?all" || !all ? "bad" : spfPolicy === "~all" || spfIssues.length ? "warn" : "ok";
  }

  // DMARC: TXT em _dmarc.<domínio>
  const dm = txt.filter((t) => t.name === `_dmarc.${z}` && /^v=dmarc1/i.test(t.v));
  const dmIssues: string[] = [];
  let dmLevel: Level = "none", p: string | null = null, sp: string | null = null, pct: number | null = null, rua: string[] = [];
  if (dm.length) {
    const tags = new Map(dm[0].v.split(";").map((x) => x.trim()).filter(Boolean).map((x) => { const i = x.indexOf("="); return [x.slice(0, i).trim().toLowerCase(), x.slice(i + 1).trim()] as const; }));
    p = tags.get("p")?.toLowerCase() ?? null; sp = tags.get("sp")?.toLowerCase() ?? null;
    pct = tags.has("pct") ? Number(tags.get("pct")) : null;
    rua = (tags.get("rua") || "").split(",").map((x) => x.trim().replace(/^mailto:/i, "")).filter(Boolean);
    if (dm.length > 1) dmIssues.push("Mais de um registro DMARC.");
    if (p === "none") dmIssues.push("Política 'none': só monitora, não bloqueia e-mail falso.");
    else if (p === "quarantine") dmIssues.push("Política 'quarantine': suspeitos vão para spam; 'reject' é o objetivo final.");
    else if (p !== "reject") dmIssues.push("Política (p=) ausente ou inválida.");
    if (pct !== null && pct < 100) dmIssues.push(`Aplica a política a apenas ${pct}% das mensagens.`);
    if (!rua.length) dmIssues.push("Sem destino de relatórios (rua=): não dá para saber quem envia em seu nome.");
    dmLevel = dm.length > 1 || (p !== "reject" && p !== "quarantine" && p !== "none") ? "bad" : p === "reject" && !dmIssues.length ? "ok" : p === "none" ? "bad" : "warn";
    if (p === "reject" && dmIssues.length) dmLevel = "warn";
  }

  // DKIM: qualquer registro em <seletor>._domainkey.<domínio>
  const sel = [...new Set(records.map((r) => r.name.toLowerCase()).filter((n) => n.endsWith(`._domainkey.${z}`)).map((n) => n.slice(0, n.indexOf("._domainkey"))))];
  const mx = records.filter((r) => r.type === "MX");

  const pts = { ok: 1, warn: 0.5, bad: 0.15, none: 0 } as const;
  const score = Math.round(100 * (0.35 * pts[spfLevel] + 0.45 * pts[dmLevel] + 0.2 * (sel.length ? 1 : 0)));
  return {
    spf: { level: spfLevel, record: spfs[0]?.v ?? null, policy: spfPolicy, issues: spfIssues },
    dmarc: { level: dmLevel, record: dm[0]?.v ?? null, policy: p, subPolicy: sp, pct, rua, issues: dmIssues },
    dkim: { level: sel.length ? "ok" : "none", selectors: sel },
    mx: { count: mx.length, hosts: mx.map((r) => r.content.replace(/^\d+\s+/, "")).slice(0, 5) },
    score,
  };
}
