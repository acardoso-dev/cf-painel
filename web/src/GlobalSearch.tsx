// Busca global (barra lateral): IP, ASN, caminho, host, regra, Ray ID, user-agent ou país, em todas as zonas visíveis.
// Enter abre os resultados: eventos por zona (clique abre a zona já filtrada), eventos recentes e incidentes.

import { useEffect, useRef, useState } from "react";
import { Badge, Button, Dialog, Input, Select, Text } from "@cloudflare/kumo";
import { MagnifyingGlassIcon, SparkleIcon } from "@phosphor-icons/react";
import { ActionBadge, ErrorBanner, IpLink, Loading, Mono, SeverityBadge } from "./ui";
import { api, fmtDt, fmtN, qs, type Filters } from "./lib";
import { isUnavail, PlanNotice, post, type Unavail } from "./Soc";
import { tr } from "./i18n";

interface ZoneHit { zone_id: string; zone: string; imported: boolean; n: number; ips: number; blocked: number; last_ts: string }
interface EventHit { zone_id: string; zone: string; datetime: string; action: string; source: string; client_ip: string; client_asn: string; country: string; host: string; method: string; path: string; description: string }
interface IncHit { id: number; zone_id: string; zone: string; title: string; severity: string; status: string; last_seen: string }
interface RuleHit { zone_id: string; zone: string; id: string; description: string | null; action: string | null; enabled: number; expression: string | null }
interface DnsHit { zone_id: string; zone: string; type: string; name: string; content: string; proxied: number }
interface TrustedHit { id: number; type: string; value: string; category: string; name: string | null; owner: string | null }
interface Result { q: string; hours: number; zones: ZoneHit[]; events: EventHit[]; incidents: IncHit[]; rules: RuleHit[]; dns: DnsHit[]; trusted: TrustedHit[]; total: number }

const PERIODS: Record<string, string> = { "24": tr("24 horas"), "168": tr("7 dias"), "720": tr("30 dias"), "2160": tr("90 dias") };

/** Filtro da tela de eventos que melhor representa o termo buscado. */
export function filterFor(q: string): Filters {
  if (/^as\d+$/i.test(q)) return { asn: q.replace(/^as/i, "") };
  return { q };
}

export function GlobalSearch({ onOpen, onInvestigate, onIncident }: {
  onOpen: (zoneId: string, filters: Filters, hours: number) => void;
  onInvestigate: (zoneId: string, ip: string) => void;
  onIncident: (zoneId: string) => void;
}) {
  const [text, setText] = useState("");
  const [open, setOpen] = useState(false);
  const [hours, setHours] = useState("168");
  const [res, setRes] = useState<Result | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const read = (): string[] => { try { return JSON.parse(localStorage.getItem("global-search-history") || "[]"); } catch { return []; } };
  const [history, setHistory] = useState<string[]>(read);
  // Atalhos: "/" ou Ctrl/Cmd+K focam a busca (exceto digitando em outro campo).
  useEffect(() => {
    const k = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null, typing = !!t && (/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.isContentEditable);
      if ((e.key === "k" && (e.ctrlKey || e.metaKey)) || (e.key === "/" && !typing)) { e.preventDefault(); inputRef.current?.focus(); inputRef.current?.select(); }
    };
    window.addEventListener("keydown", k); return () => window.removeEventListener("keydown", k);
  }, []);

  async function run(q: string, h: string) {
    setBusy(true); setErr(null);
    try { setRes(await api<Result>(`/api/search${qs({ q, hours: h })}`)); }
    catch (e) { setErr((e as Error).message); }
    setBusy(false);
  }
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const q = text.trim();
    if (q.length < 2) return;
    const h = [q, ...history.filter((x) => x !== q)].slice(0, 8);
    setHistory(h); try { localStorage.setItem("global-search-history", JSON.stringify(h)); } catch { /* sem storage */ }
    setOpen(true); run(q, hours);
  };
  const go = (zoneId: string, f: Filters) => { setOpen(false); onOpen(zoneId, f, Number(hours)); };
  const q = res?.q ?? "";

  // Pergunta em linguagem natural sobre o resultado acima, respondida pela IA configurada no painel.
  const [question, setQuestion] = useState("");
  const [asking, setAsking] = useState(false);
  const [answer, setAnswer] = useState<{ reply: string; note?: string } | Unavail | null>(null);
  const ask = async (e: React.FormEvent) => {
    e.preventDefault();
    const text2 = question.trim();
    if (text2.length < 3 || !res) return;
    setAsking(true); setAnswer(null);
    try { setAnswer(await post<{ available: true; reply: string; note?: string } | Unavail>("/api/search/ask", { q: res.q, hours: Number(hours), question: text2 })); }
    catch (e2) { setAnswer({ available: false, reason: "config", message: (e2 as Error).message }); }
    setAsking(false);
  };

  return (
    <>
      <form onSubmit={submit} role="search" className="px-2 pb-2 group-data-[state=collapsed]/sidebar:hidden">
        <Input ref={inputRef} size="sm" className="w-full" aria-label={tr("Busca global")} placeholder={tr("Buscar IP, ASN, path, host… ( / )")}
          list="global-search-history" value={text} onChange={(e) => setText(e.target.value)} />
        <datalist id="global-search-history">{history.map((h) => <option key={h} value={h} />)}</datalist>
      </form>

      <Dialog.Root open={open} onOpenChange={setOpen}>
        <Dialog size="xl" className="max-h-[85vh] overflow-y-auto p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <Dialog.Title className="text-lg font-semibold">{tr("Busca global")}: <Mono>{q || text}</Mono></Dialog.Title>
            <div className="flex items-center gap-2">
              <Select aria-label={tr("Período")} size="sm" className="w-36" value={hours} items={PERIODS}
                onValueChange={(v) => { if (!v) return; setHours(String(v)); run(text.trim(), String(v)); }} />
              <Button size="sm" variant="secondary" icon={<MagnifyingGlassIcon />} onClick={() => run(text.trim(), hours)}>{tr("Buscar")}</Button>
            </div>
          </div>
          <Dialog.Description className="mt-1 text-kumo-subtle">
            {tr("Procura em todos os domínios por IP, ASN, caminho, host, regra, Ray ID, user-agent e país.")}
          </Dialog.Description>

          <div className="mt-4 flex flex-col gap-5">
            {err && <ErrorBanner message={err} />}
            {busy && !res ? <Loading /> : res && (
              res.total === 0 && res.incidents.length === 0 && res.rules.length + res.dns.length + res.trusted.length === 0 ? (
                <Text variant="secondary">{tr("Nada encontrado neste período. Tente um período maior ou outro termo.")}</Text>
              ) : (
                <>
                  {res.total > 0 && <section>
                    <Text bold>{tr("Onde apareceu")} · {fmtN(res.total)} {tr("eventos")}</Text>
                    <div className="mt-2 flex flex-col gap-1">
                      {res.zones.map((z) => (
                        <button key={z.zone_id} type="button" onClick={() => go(z.zone_id, filterFor(res.q))}
                          className="flex cursor-pointer flex-wrap items-center gap-x-4 gap-y-1 rounded-lg border border-kumo-hairline px-3 py-2 text-left hover:bg-kumo-control">
                          <span className="min-w-40 font-medium">{z.zone}</span>
                          {z.imported && <Badge variant="outline">CSV</Badge>}
                          <span className="tabular-nums">{fmtN(z.n)} {tr("eventos")}</span>
                          <span className="tabular-nums text-kumo-subtle">{fmtN(z.ips)} IPs</span>
                          <span className="tabular-nums text-kumo-subtle">{fmtN(z.blocked)} {tr("bloqueados")}</span>
                          <span className="ml-auto text-xs text-kumo-subtle">{tr("último")}: {fmtDt(z.last_ts)}</span>
                        </button>
                      ))}
                    </div>
                  </section>}

                  {res.events.length > 0 && (
                    <section>
                      <Text bold>{tr("Eventos mais recentes")}</Text>
                      <div className="mt-2 overflow-x-auto">
                        <table className="w-full text-sm">
                          <thead><tr className="text-left text-kumo-subtle">
                            <th className="py-1 pr-3 font-medium">{tr("Data/hora")}</th><th className="pr-3 font-medium">{tr("Domínio")}</th><th className="pr-3 font-medium">{tr("Ação")}</th>
                            <th className="pr-3 font-medium">IP</th><th className="pr-3 font-medium">{tr("País")}</th><th className="font-medium">{tr("Requisição")}</th>
                          </tr></thead>
                          <tbody>
                            {res.events.slice(0, 12).map((e, i) => (
                              <tr key={i} className="cursor-pointer border-t border-kumo-hairline hover:bg-kumo-control" onClick={() => go(e.zone_id, filterFor(res.q))}>
                                <td className="whitespace-nowrap py-1.5 pr-3"><Mono>{fmtDt(e.datetime)}</Mono></td>
                                <td className="pr-3">{e.zone}</td>
                                <td className="pr-3"><ActionBadge action={e.action} /></td>
                                <td className="pr-3" onClick={(ev) => ev.stopPropagation()}><IpLink ip={e.client_ip} onInvestigate={(ip) => { setOpen(false); onInvestigate(e.zone_id, ip); }} /></td>
                                <td className="pr-3">{e.country}</td>
                                <td className="max-w-80 truncate" title={`${e.host}${e.path}`}><Mono>{e.method} {e.host}{e.path}</Mono></td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </section>
                  )}

                  {res.rules.length > 0 && (
                    <section>
                      <Text bold>{tr("Regras do WAF")}</Text>
                      <div className="mt-2 flex flex-col gap-1">
                        {res.rules.map((r, i) => (
                          <button key={i} type="button" onClick={() => go(r.zone_id, { rule: r.id })} className="flex cursor-pointer items-center gap-3 rounded-lg border border-kumo-hairline px-3 py-2 text-left hover:bg-kumo-control">
                            <Badge variant="outline">{r.action || "—"}</Badge>
                            <span className="min-w-0 flex-1 truncate">{r.description || r.id}{!r.enabled && <span className="ml-2 text-xs text-kumo-subtle">({tr("desligada")})</span>}</span>
                            <span className="text-xs text-kumo-subtle">{r.zone}</span>
                          </button>
                        ))}
                      </div>
                    </section>
                  )}

                  {res.dns.length > 0 && (
                    <section>
                      <Text bold>DNS</Text>
                      <div className="mt-2 flex flex-col gap-1">
                        {res.dns.map((d, i) => (
                          <div key={i} className="flex items-center gap-3 rounded-lg border border-kumo-hairline px-3 py-2 text-sm">
                            <Badge variant="outline">{d.type}</Badge><Mono>{d.name}</Mono><span className="min-w-0 flex-1 truncate text-kumo-subtle"><Mono>{d.content}</Mono></span>
                            <span className="text-xs text-kumo-subtle">{d.proxied ? "proxied" : "DNS only"} · {d.zone}</span>
                          </div>
                        ))}
                      </div>
                    </section>
                  )}

                  {res.trusted.length > 0 && (
                    <section>
                      <Text bold>{tr("Lista de confiáveis")}</Text>
                      <div className="mt-2 flex flex-col gap-1">
                        {res.trusted.map((t) => (
                          <div key={t.id} className="flex items-center gap-3 rounded-lg border border-kumo-hairline px-3 py-2 text-sm">
                            <Badge variant="outline">{t.type}</Badge><Mono>{t.value}</Mono><span className="min-w-0 flex-1 truncate">{t.name || "—"}</span>
                            <span className="text-xs text-kumo-subtle">{t.category}{t.owner ? ` · ${t.owner}` : ""}</span>
                          </div>
                        ))}
                      </div>
                    </section>
                  )}

                  {res.incidents.length > 0 && (
                    <section>
                      <Text bold>{tr("Incidentes relacionados")}</Text>
                      <div className="mt-2 flex flex-col gap-1">
                        {res.incidents.map((i) => (
                          <button key={i.id} type="button" onClick={() => { setOpen(false); onIncident(i.zone_id); }}
                            className="flex cursor-pointer items-center gap-3 rounded-lg border border-kumo-hairline px-3 py-2 text-left hover:bg-kumo-control">
                            <SeverityBadge s={i.severity} /><span className="min-w-0 flex-1 truncate">#{i.id} · {i.title}</span>
                            <span className="text-xs text-kumo-subtle">{i.zone}</span>
                          </button>
                        ))}
                      </div>
                    </section>
                  )}
                </>
              )
            )}
            {res && (
              <section className="rounded-lg border border-kumo-hairline p-3">
                <Text bold><SparkleIcon className="inline" /> {tr("Perguntar à IA sobre este resultado")}</Text>
                <form onSubmit={ask} className="mt-2 flex gap-2">
                  <Input aria-label={tr("Pergunta")} className="flex-1" placeholder={tr("Ex.: isso parece um ataque de força bruta?")}
                    value={question} onChange={(e) => setQuestion(e.target.value)} />
                  <Button type="submit" size="sm" variant="secondary" loading={asking} disabled={question.trim().length < 3}>{tr("Perguntar")}</Button>
                </form>
                {answer && (isUnavail(answer) ? <div className="mt-2"><PlanNotice d={answer} /></div> : (
                  <div className="mt-2 whitespace-pre-wrap text-sm">{answer.reply}{answer.note && <div className="mt-2"><Badge variant="neutral">{answer.note}</Badge></div>}</div>
                ))}
              </section>
            )}
          </div>
          <div className="mt-5 flex justify-end"><Dialog.Close render={(p) => <Button {...p} variant="secondary">{tr("Fechar")}</Button>} /></div>
        </Dialog>
      </Dialog.Root>
    </>
  );
}
