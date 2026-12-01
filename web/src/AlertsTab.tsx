// Aba "Alertas" das configurações do painel: e-mail, Teams e Slack.

import { useEffect, useState } from "react";
import { Badge, Banner, Button, Input, LayerCard, Select, Switch, Text, useKumoToastManager } from "@cloudflare/kumo";
import { InfoIcon, PaperPlaneTiltIcon } from "@phosphor-icons/react";
import { api, fmtDt, markFresh } from "./lib";
import { ErrorBanner, Loading, Mono, useApi } from "./ui";
import { tr } from "./i18n";

interface AlertsData {
  email: { to: string[]; from: string; bindingPresent: boolean };
  teams: { configured: boolean; masked: string; fromSecret: boolean };
  slack: { configured: boolean; masked: string; fromSecret: boolean };
  events: string[]; allEvents: string[]; minSeverity: string; severities: string[]; panelUrl: string; maxPerHour: number; lang: "pt" | "en";
  log: { at: string; type: string; title: string; channels: string | null; result: string }[];
}

const EVENT_PT: Record<string, [string, string]> = {
  incident: [tr("Incidente novo"), tr("Só incidentes da severidade mínima para cima.")],
  sla: [tr("SLA de incidente estourado"), tr("Incidente Crítico ou Alto continua novo além do prazo de reconhecimento (padrão 30 min).")],
  write: [tr("Alteração feita pelo painel"), tr("Regras, DNS, configurações, acessos e a própria configuração de alertas.")],
  token: [tr("Token da Cloudflare"), tr("Expira em até 14 dias ou ficou inativo.")],
  ingest: [tr("Coleta parada"), tr("Uma zona ficou mais de 90 min sem coletar eventos, ou com erro.")],
  drift: [tr("Mudança feita fora do painel"), tr("DNS, regras ou configurações alteradas direto na Cloudflare (deriva de configuração).")],
  exposure: [tr("Exposição grave"), tr("IP de origem vazando, CNAME órfão ou outro achado de severidade alta (varredura diária).")],
  ct: [tr("Certificado para nome desconhecido"), tr("Certificate Transparency: certificado novo para um subdomínio sem registro DNS.")],
  noc: ["NOC e login", tr("Pico de tráfego, 5xx alto, credential stuffing ou força bruta.")],
  cfaudit: [tr("Ação sensível na conta Cloudflare"), tr("Tokens, membros, MFA, cobrança, exclusões (log de auditoria da conta).")],
};

async function send(path: string, method: "PUT" | "POST", body: unknown) {
  const r = await api<{ message?: string; ok?: boolean; results?: Record<string, string> }>(path, {
    method, body: JSON.stringify(body), headers: { "Content-Type": "application/json" },
  });
  markFresh();
  return r;
}

function Channel({ title, children, status }: { title: string; children: React.ReactNode; status: React.ReactNode }) {
  return (
    <LayerCard>
      <LayerCard.Secondary className="flex items-center justify-between gap-2"><span>{title}</span>{status}</LayerCard.Secondary>
      <LayerCard.Primary className="flex flex-col gap-3">{children}</LayerCard.Primary>
    </LayerCard>
  );
}

export function AlertsTab({ canEdit }: { canEdit: boolean }) {
  const toasts = useKumoToastManager();
  const [reload, setReload] = useState(0);
  const { data, error, loading } = useApi(() => api<AlertsData>("/api/alerts"), [reload]);
  const [busy, setBusy] = useState("");
  const [to, setTo] = useState(""); const [from, setFrom] = useState("");
  const [teams, setTeams] = useState(""); const [slack, setSlack] = useState("");
  const [panelUrl, setPanelUrl] = useState("");
  useEffect(() => { if (data) { setTo(data.email.to.join(", ")); setFrom(data.email.from); setPanelUrl(data.panelUrl); } }, [data]);

  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;

  const act = async (key: string, fn: () => Promise<unknown>, ok: string) => {
    setBusy(key);
    try { await fn(); toasts.add({ title: ok }); setReload((n) => n + 1); }
    catch (e) { toasts.add({ title: tr("Não aplicado"), description: (e as Error).message, variant: "error" }); }
    finally { setBusy(""); }
  };
  const save = (key: string, body: unknown, ok = tr("Salvo")) => act(key, () => send("/api/alerts", "PUT", body), ok);
  const test = (channel: string) => act("test-" + channel, async () => {
    const r = await send("/api/alerts/test", "POST", { channel });
    const bad = Object.entries(r.results || {}).filter(([, v]) => v !== "ok");
    if (bad.length) throw new Error(bad.map(([k, v]) => `${k}: ${v}`).join(" · "));
  }, "Teste enviado");
  const dot = (ok: boolean, label: string) => <Badge variant={ok ? "success" : "neutral"} appearance="dot">{label}</Badge>;
  const emailOn = data.email.to.length > 0 && !!data.email.from && data.email.bindingPresent;
  const toggleEvent = (e: string, on: boolean) =>
    save("ev", { events: on ? [...new Set([...data.events, e])] : data.events.filter((x) => x !== e) }, tr("Tipos de alerta atualizados"));

  return (
    <div className="flex flex-col gap-4">
      {!canEdit && <Text variant="secondary" size="xs">{tr("Somente leitura: só quem vê todas as zonas altera os alertas.")}</Text>}

      <Channel title={tr("E-mail")} status={dot(emailOn, emailOn ? tr("configurado") : tr("desligado"))}>
        {!data.email.bindingPresent && (
          <Banner variant="alert" icon={<InfoIcon weight="fill" />} title={tr("Binding de e-mail ausente")}
            description={tr("Descomente o bloco [[send_email]] no wrangler.toml e faça o deploy. O envio usa o Cloudflare Email Service: o domínio do remetente precisa estar configurado lá, e no plano Free só vai para endereços verificados no Email Routing.")} />
        )}
        <Input label={tr("Destinatários (até 5, separados por vírgula)")} value={to} disabled={!canEdit} placeholder={tr("soc@exemplo.com, csirt@exemplo.com")} onChange={(e) => setTo(e.target.value)} />
        <Input label={tr("Remetente")} value={from} disabled={!canEdit} placeholder={tr("alertas@seudominio.com")} onChange={(e) => setFrom(e.target.value)} />
        {canEdit && (
          <div className="flex gap-2">
            <Button variant="primary" loading={busy === "email"} onClick={() => save("email", { email_to: to, email_from: from })}>{tr("Salvar e-mail")}</Button>
            <Button icon={<PaperPlaneTiltIcon />} disabled={!emailOn} loading={busy === "test-email"} onClick={() => test("email")}>{tr("Enviar teste")}</Button>
          </div>
        )}
      </Channel>

      {(["teams", "slack"] as const).map((k) => {
        const c = data[k]; const v = k === "teams" ? teams : slack; const setV = k === "teams" ? setTeams : setSlack;
        return (
          <Channel key={k} title={k === "teams" ? "Microsoft Teams" : "Slack"} status={dot(c.configured, c.configured ? tr("configurado") : tr("desligado"))}>
            {k === "teams" && (
              <Text variant="secondary" size="sm">
                {tr("Use o webhook do")} <b>{tr("Workflows")}</b>{tr(": no canal, ••• → Workflows → \"Post to a channel when a webhook request is received\". Os conectores antigos do Office 365 foram desativados e não funcionam.")}
              </Text>
            )}
            {k === "slack" && <Text variant="secondary" size="sm">{tr("Crie um Incoming Webhook no seu app do Slack (api.slack.com/apps → Incoming Webhooks) e cole a URL.")}</Text>}
            {c.configured && <Text size="sm">{tr("Atual:")} <Mono>{c.masked}</Mono>{c.fromSecret && tr(" (definido por segredo do Worker; não editável aqui)")}</Text>}
            {canEdit && !c.fromSecret && (
              <Input label={c.configured ? tr("Trocar URL do webhook") : tr("URL do webhook")} type="password" autoComplete="off" value={v}
                placeholder={k === "teams" ? "https://prod-00.westus.logic.azure.com/workflows/…" : "https://hooks.slack.com/services/T…/B…/…"}
                onChange={(e) => setV(e.target.value)} />
            )}
            {canEdit && (
              <div className="flex flex-wrap gap-2">
                {!c.fromSecret && <Button variant="primary" disabled={!v.trim()} loading={busy === k} onClick={() => save(k, { [`${k}_url`]: v.trim() }, tr("Webhook salvo")).then(() => setV(""))}>{tr("Salvar")}</Button>}
                <Button icon={<PaperPlaneTiltIcon />} disabled={!c.configured} loading={busy === "test-" + k} onClick={() => test(k)}>{tr("Enviar teste")}</Button>
                {c.configured && !c.fromSecret && <Button variant="secondary-destructive" loading={busy === "rm-" + k} onClick={() => act("rm-" + k, () => send("/api/alerts", "PUT", { [`${k}_url`]: "" }), tr("Canal removido"))}>{tr("Remover")}</Button>}
              </div>
            )}
          </Channel>
        );
      })}

      <LayerCard>
        <LayerCard.Secondary>{tr("O que dispara alerta")}</LayerCard.Secondary>
        <LayerCard.Primary className="flex flex-col gap-3">
          {data.allEvents.map((e) => (
            <div key={e} className="flex items-start justify-between gap-4">
              <div><Text bold>{EVENT_PT[e]?.[0] ?? e}</Text><Text variant="secondary" size="xs">{EVENT_PT[e]?.[1]}</Text></div>
              <Switch size="sm" aria-label={EVENT_PT[e]?.[0] ?? e} checked={data.events.includes(e)} disabled={!canEdit}
                onCheckedChange={(on) => toggleEvent(e, on)} />
            </div>
          ))}
          <div className="grid max-w-sm grid-cols-1 gap-3 pt-1">
            <Select label={tr("Severidade mínima de incidente")} value={data.minSeverity} disabled={!canEdit}
              items={Object.fromEntries(data.severities.map((s) => [s, s]))} onValueChange={(v) => save("sev", { min_severity: String(v) }, tr("Severidade atualizada"))} />
            <Select label={tr("Idioma dos alertas")} value={data.lang} disabled={!canEdit}
              items={{ pt: "Português", en: "English" }} onValueChange={(v) => save("lang", { lang: String(v) }, tr("Idioma atualizado"))} />
            <Input label={tr("Endereço do painel (vira botão nos alertas)")} value={panelUrl} disabled={!canEdit} placeholder={tr("https://waf.seudominio.com")}
              onChange={(e) => setPanelUrl(e.target.value)} onBlur={() => panelUrl !== data.panelUrl && save("url", { panel_url: panelUrl }, tr("Endereço salvo"))} />
          </div>
          <Text variant="secondary" size="xs">{tr("No máximo")} {data.maxPerHour} {tr("alertas por hora; o mesmo incidente ou zona não se repete. Mudar canais avisa os canais antigos antes.")}</Text>
        </LayerCard.Primary>
      </LayerCard>

      <LayerCard>
        <LayerCard.Secondary>{tr("Últimos envios")}</LayerCard.Secondary>
        <LayerCard.Primary className="flex flex-col divide-y divide-kumo-hairline">
          {data.log.length === 0 ? <Text variant="secondary">{tr("Nenhum alerta enviado ainda.")}</Text> : data.log.map((l, i) => (
            <div key={i} className="grid grid-cols-[9rem_minmax(0,1fr)] gap-3 py-2 first:pt-0 last:pb-0">
              <Text variant="mono-secondary">{fmtDt(l.at)}</Text>
              <div className="min-w-0">
                <Text size="sm" truncate>{l.title}</Text>
                <Text variant="secondary" size="xs" truncate>{l.type}{l.channels ? ` · ${l.channels}` : ""}</Text>
              </div>
            </div>
          ))}
        </LayerCard.Primary>
      </LayerCard>
    </div>
  );
}
