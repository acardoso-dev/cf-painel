import { anomalies, wafCoverage } from "./detect";
import { pruneActivity } from "./activity";
import { runIocChecks, runSlaChecks } from "./soc";
import { runWithLang, parseLang, tr } from "./i18n";
import { runAlertChecks, loadAlertCfg } from "./alerts";
import { runNocChecks } from "./noc";
import { runCfAuditChecks } from "./cfaudit";
import { scanAllZones } from "./exposure";
import { runFeedIocChecks, syncThreatFeeds } from "./community-feed";
import type { Env } from "./env";
import { accessToken, verifyAccess } from "./access";
import { resolvePrincipal } from "./authz";
import { withConfig } from "./config";
import { expireIpRules } from "./write";
import { handleApi } from "./api";
import { syncAllConfig, syncAllEvents } from "./sync";
import { correlateAll } from "./incidents";
import { autoTrustLogin } from "./panelTrust";
import { runScheduledReports } from "./reports";
import { enforceStorage, flushUsage, getBudget, limits, Meter, meteredDb } from "./usage";

const SECURITY_HEADERS: Record<string, string> = {
  // script-src/connect-src liberam static.cloudflareinsights.com e cloudflareinsights.com: é o beacon do
  // Cloudflare Web Analytics, que a própria Cloudflare injeta na página na borda da zona (fora do controle do Worker).
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self' https://static.cloudflareinsights.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self' https://cloudflareinsights.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
  "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
};

function withHeaders(res: Response): Response {
  const r = new Response(res.body, res);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) r.headers.set(k, v);
  return r;
}

/** Cria um env "medido" para esta invocação: conta subrequests e linhas lidas/escritas do D1. */
function metered(env: Env): { env: Env; meter: Meter } {
  const meter = new Meter(limits(env).subrequests);
  return { env: { ...env, DB: meteredDb(env.DB, meter), METER: meter }, meter };
}

export default {
  async fetch(req: Request, rawEnv: Env, ctx: ExecutionContext): Promise<Response> {
    const who = await verifyAccess(req, rawEnv).catch((e) => {
      console.error("Erro validando Access:", e);
      return null;
    });
    if (!who) return withHeaders(new Response("403 — acesso negado (Cloudflare Access)", { status: 403 }));

    const url = new URL(req.url);
    // Uma vez por carregamento de página (não a cada chamada de API): confia automaticamente no IP de
    // quem acabou de logar, na regra de WAF "Bloquear este painel" (se existir e usar desafio gerenciado).
    // Só analistas: um leitor não pode ampliar a lista de IPs isentos de desafio.
    if (url.pathname === "/" && !who.dev) {
      ctx.waitUntil((async () => {
        const p = await resolvePrincipal(req, await withConfig(rawEnv), who, accessToken(req));
        if (p.role === "analyst") await autoTrustLogin(rawEnv, url.hostname, who.email, req.headers.get("CF-Connecting-IP"));
      })().catch((e) => console.error("autoTrust:", (e as Error).message)));
    }
    if (!url.pathname.startsWith("/api/")) return withHeaders(await rawEnv.ASSETS.fetch(req));

    // Proteção simples contra CSRF nas rotas que alteram estado.
    if (req.method !== "GET" && req.headers.get("X-Requested-With") !== "panel") {
      return withHeaders(new Response("CSRF", { status: 403 }));
    }
    const { env, meter } = metered({ ...(await withConfig(rawEnv)), RAW_ENV: rawEnv });
    try {
      const principal = await resolvePrincipal(req, env, who, accessToken(req));
      return withHeaders(await runWithLang(parseLang(req.headers.get("X-Lang")), () => handleApi(req, env, ctx, principal)));
    } catch (e) {
      const status = (e as { status?: number }).status ?? 500;
      const ray = req.headers.get("cf-ray") || "";
      console.error(`[${ray}]`, e);
      // B2: erros internos não expõem detalhes ao navegador; 4xx (cota, permissão, validação) mantêm a mensagem.
      const error = status >= 500 ? runWithLang(parseLang(req.headers.get("X-Lang")), () => tr("Erro interno. Referência: {0}.", [ray || tr("sem ray id")])) : (e as Error).message;
      return withHeaders(new Response(JSON.stringify({ error, code: status === 403 ? "forbidden" : undefined }), {
        status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      }));
    } finally {
      ctx.waitUntil(flushUsage(rawEnv.DB, meter));
    }
  },

  // Um único Cron Trigger (*/10): o plano gratuito permite só 5 por conta.
  // Na execução do início de cada hora roda configuração + limpeza; nas demais, eventos.
  async scheduled(event: ScheduledController, rawEnv: Env, ctx: ExecutionContext) {
    const { env, meter } = metered(await withConfig(rawEnv));
    const minute = new Date(event.scheduledTime).getUTCMinutes();
    const alertLang = (await loadAlertCfg(env).catch(() => null))?.lang ?? "pt";
    ctx.waitUntil(runWithLang(alertLang, async () => {
      try {
        const budget = await getBudget(env, env.DB);
        // Regras de IP temporárias criadas pelo painel: remove as vencidas (só com ALLOW_WRITE).
        const expired = await expireIpRules(env).catch((e) => { console.error("expiração:", (e as Error).message); return 0; });
        if (expired) console.log("ip rules expiradas:", expired);
        if (minute < 10) {
          const st = await enforceStorage(env, env.DB, meter, budget);
          // Correlação primeiro (barata e mais importante), depois a configuração com o orçamento que sobrar.
          const inc = budget.canReport ? await correlateAll(env, meter) : "pulada (cota de leitura)";
          const cfg = await syncAllConfig(env, budget);
          const al = await runAlertChecks(env).catch((e) => tr("erro: {0}", [(e as Error).message]));
          console.log("hourly", JSON.stringify({ storage: st, incidents: inc, config: cfg, alerts: al, subrequests: meter.subrequests }));
        } else {
          const r = await syncAllEvents(env, budget);
          console.log("events", JSON.stringify({ ...r, subrequests: meter.subrequests, written: meter.rowsWritten }));
          // Janela 20-29: relatórios agendados (semanal na segunda, mensal no 1º dia útil), uma tentativa por hora entre 08h e 12h locais.
          if (minute >= 20 && minute < 30) {
            const rep = await runScheduledReports(env, event.scheduledTime, alertLang).catch((e) => tr("erro: {0}", [(e as Error).message]));
            if (rep !== "off" && rep !== "fora da janela") console.log("reports", rep);
          }
          // Janela 30-39: verificações de NOC/login e auditoria da conta (1x/h) e, às 07h UTC, varredura de exposição/CT (1x/dia).
          if (minute >= 30 && minute < 40) {
            await runNocChecks(env).catch((e) => console.error("noc:", (e as Error).message));
            await runCfAuditChecks(env);
            await runIocChecks(env).catch((e) => console.error("ioc:", (e as Error).message));
            await runFeedIocChecks(env).catch((e) => console.error("feed-ioc:", (e as Error).message));
            await wafCoverage(env, null, true).catch((e) => console.error("wafcov:", (e as Error).message));
            await anomalies(env, null, true).catch((e) => console.error("anom:", (e as Error).message));
            await pruneActivity(env).catch((e) => console.error("atividade:", (e as Error).message));
            await runSlaChecks(env).catch((e) => console.error("sla:", (e as Error).message));
            if (new Date(event.scheduledTime).getUTCHours() === 7) {
              const ex = await scanAllZones(env).catch((e) => tr("erro: {0}", [(e as Error).message]));
              console.log("exposure", ex);
              const feeds = await syncThreatFeeds(env).catch((e) => ({ error: (e as Error).message }));
              console.log("threat-feeds", JSON.stringify(feeds));
            }
          }
        }
      } catch (e) {
        console.error("scheduled:", (e as Error).message);
      } finally {
        await flushUsage(rawEnv.DB, meter);
      }
    }));
  },
} satisfies ExportedHandler<Env>;
