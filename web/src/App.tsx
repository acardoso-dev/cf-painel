import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Badge, Banner, Button, Dialog, Empty, Input, Select, Sidebar, Text, Toasty, TooltipProvider, useKumoToastManager, useSidebar,
} from "@cloudflare/kumo";
import {
  ArrowsClockwiseIcon, BinocularsIcon, ChartBarIcon, FilePdfIcon, ClockCounterClockwiseIcon, CodeIcon, CrosshairIcon, TargetIcon, PresentationChartIcon, DatabaseIcon, GearSixIcon, GraphIcon, HeartbeatIcon, HourglassIcon, ListMagnifyingGlassIcon, ListChecksIcon, MagnifyingGlassIcon, PulseIcon, ShieldWarningIcon, SirenIcon, SparkleIcon, TreeStructureIcon, UserFocusIcon, GaugeIcon, ShieldCheckeredIcon, SlidersHorizontalIcon, TableIcon, GlobeHemisphereWestIcon, GlobeIcon, LockKeyIcon, MoonIcon, ShieldCheckIcon, SignOutIcon, SunIcon, UploadSimpleIcon, WarningCircleIcon,
} from "@phosphor-icons/react";
import { GlobalSearch } from "./GlobalSearch";
import { ago, api, fmtN, logout, markFresh, renewSession, setMe as setMeStore, setSession, type Filters, type Me, type Zone } from "./lib";
import SessionClock from "./SessionClock";
import { Overview } from "./Overview";
import { Events } from "./Events";
import { Rules } from "./Rules";
import { Dns } from "./Dns";
import { Settings } from "./Settings";
import { Actions } from "./Actions";
import { Incidents } from "./Incidents";
import { Advanced } from "./Advanced";
import { Hunting } from "./Hunting";
import { Targets } from "./Targets";
import { Executive } from "./Executive";
import { Investigate } from "./Investigate";
import { Timeline } from "./Timeline";
import { AttackGraph } from "./AttackGraph";
import { Coverage } from "./Coverage";
import { WorldMap } from "./WorldMap";
import { Health, INGEST_LABEL, type BudgetInfo } from "./Health";
import { ErrorBanner } from "./ui";
import { PanelSettings } from "./PanelSettings";
import { ApiDocs } from "./ApiDocs";
import { Posture } from "./Posture";
import { Reports } from "./Reports";
import { SocPage } from "./Soc";
import { TrustedPage } from "./Trusted";
import { TrafficHub } from "./TrafficHub";
import { Explorer } from "./Explorer";
import { ImportPage } from "./Import";
import { tr, getLang, setLang } from "./i18n";

type Tab = "executive" | "targets" | "trusted" | "soc" | "reports" | "overview" | "incidents" | "advanced" | "events" | "timeline" | "map" | "graph" | "coverage" | "actions" | "hunting" | "explorer" | "ip" | "traffic" | "rules" | "dns" | "settings" | "posture" | "health";
const TAB_VALUES = new Set<string>(["executive", "targets", "trusted", "soc", "reports", "overview", "incidents", "advanced", "events", "timeline", "map", "graph", "coverage", "actions", "hunting", "explorer", "ip", "traffic", "rules", "dns", "settings", "posture", "health"]);

// Link direto de um alerta (e-mail/Teams/Slack): além do nome da zona (formato já existente), o hash pode
// trazer uma query string — #<zona>?tab=incidents&id=123 — pra abrir direto na aba (e, pra incidentes, no
// próprio incidente) que gerou o alerta, em vez de cair sempre na visão geral. "page=settings" pula a zona
// e vai pra Configurações (usado pelos alertas que não são de uma zona específica, como token/auditoria).
function parseDeepLink(raw: string): { zoneName: string; tab?: Tab; sub?: string; id?: number; page?: "settings" } {
  const qIdx = raw.indexOf("?");
  const zoneName = decodeURIComponent(qIdx === -1 ? raw : raw.slice(0, qIdx));
  if (qIdx === -1) return { zoneName };
  const p = new URLSearchParams(raw.slice(qIdx + 1));
  const out: { zoneName: string; tab?: Tab; sub?: string; id?: number; page?: "settings" } = { zoneName };
  const t = p.get("tab"); if (t && TAB_VALUES.has(t)) out.tab = t as Tab;
  const s = p.get("sub"); if (s) out.sub = s;
  const idStr = p.get("id"); if (idStr && /^\d+$/.test(idStr)) out.id = Number(idStr);
  if (p.get("page") === "settings") out.page = "settings";
  return out;
}
type Mod = { value: Tab; label: string; icon: React.ElementType };
const MODULE_GROUPS: { label: string; items: Mod[] }[] = [
  { label: tr("Monitoramento"), items: [
    { value: "executive", label: tr("Resumo executivo"), icon: PresentationChartIcon },
    { value: "overview", label: tr("Visão geral"), icon: ChartBarIcon },
    { value: "incidents", label: tr("Incidentes"), icon: SirenIcon },
    { value: "events", label: tr("Eventos WAF"), icon: ListMagnifyingGlassIcon },
    { value: "timeline", label: tr("Linha do tempo"), icon: ClockCounterClockwiseIcon },
    { value: "map", label: tr("Mapa-múndi"), icon: GlobeIcon },
    { value: "graph", label: tr("Grafo de ataque"), icon: GraphIcon },
    { value: "reports", label: tr("Relatórios"), icon: FilePdfIcon },
  ] },
  { label: tr("Detecção e resposta"), items: [
    { value: "soc", label: tr("SOC e detecção"), icon: SirenIcon },
    { value: "trusted", label: tr("Inventário confiável"), icon: ShieldCheckeredIcon },
  ] },
  { label: tr("Investigação"), items: [
    { value: "actions", label: tr("Ações e regras"), icon: CrosshairIcon },
    { value: "hunting", label: tr("Hunting"), icon: TreeStructureIcon },
    { value: "targets", label: tr("Alvos encontrados"), icon: TargetIcon },
    { value: "explorer", label: tr("Explorador de eventos"), icon: MagnifyingGlassIcon },
    { value: "ip", label: tr("Investigação de IP"), icon: UserFocusIcon },
    { value: "advanced", label: tr("Recursos avançados"), icon: SparkleIcon },
  ] },
  { label: tr("Proteção e infraestrutura"), items: [
    { value: "traffic", label: tr("Tráfego e desempenho"), icon: PulseIcon },
    { value: "rules", label: tr("Configuração de regras"), icon: ShieldWarningIcon },
    { value: "dns", label: tr("DNS"), icon: DatabaseIcon },
    { value: "coverage", label: tr("Cobertura e pontos cegos"), icon: BinocularsIcon },
    { value: "settings", label: tr("Configurações"), icon: SlidersHorizontalIcon },
    { value: "posture", label: tr("Postura"), icon: ShieldCheckeredIcon },
    { value: "health", label: tr("Saúde da ingestão"), icon: HeartbeatIcon },
  ] },
];
const RANGES: Record<string, string> = {
  "1": "1 hora", "24": tr("24 horas"), "168": tr("7 dias"), "720": tr("30 dias"), "2160": tr("90 dias"), "4320": tr("180 dias"),
};

function useTheme() {
  const [dark, setDark] = useState(() => document.documentElement.dataset.mode !== "light");
  useEffect(() => {
    document.documentElement.dataset.mode = dark ? "dark" : "light";
    try { localStorage.setItem("panel-theme", dark ? "dark" : "light"); } catch { /* ignore */ }
  }, [dark]);
  return [dark, setDark] as const;
}

/** Logo do gr-cyber.dev: completa com o menu aberto, só o "gr" na faixa recolhida. */
function SidebarBrand() {
  const { state } = useSidebar();
  if (state === "collapsed") {
    return <img src="/logo-mark.png" alt={tr("gr-cyber")} width={28} height={28} className="mx-auto size-7 rounded-md" />;
  }
  return (
    <div className="flex items-center gap-3 px-1">
      <img src="/logo.png" alt={tr("gr-cyber")} width={278} height={100} className="h-7 w-auto shrink-0" />
      <span className="h-5 w-px shrink-0 bg-kumo-line" aria-hidden="true" />
      <Text bold truncate>{tr("Painel WAF")}</Text>
    </div>
  );
}

/** Rodapé do menu. Recolhido, sobra só o botão de reabrir (os outros botões ficavam cortados e escondiam o gatilho). */
function SidebarActions({ me, dark, onTheme, onLogout }: { me: string; dark: boolean; onTheme: () => void; onLogout: () => void }) {
  const { state } = useSidebar();
  if (state === "collapsed") return <Sidebar.Trigger className="-ml-1.5" />;
  return (
    <div className="flex w-full items-center justify-between gap-2">
      <Text variant="secondary" size="xs" truncate>{me}</Text>
      <div className="flex items-center gap-1">
        <Button size="sm" variant="ghost" shape="square" aria-label={dark ? tr("Tema claro") : tr("Tema escuro")}
          icon={dark ? <SunIcon /> : <MoonIcon />} onClick={onTheme} />
        <Button size="sm" variant="ghost" aria-label={tr("Idioma")} title={getLang() === "pt" ? "Switch to English" : "Mudar para português"}
          onClick={() => setLang(getLang() === "pt" ? "en" : "pt")}>{getLang() === "pt" ? "EN" : "PT"}</Button>
        <Button size="sm" variant="ghost" shape="square" aria-label={tr("Sair")} title={tr("Sair (encerrar sessão do Access)")}
          icon={<SignOutIcon />} onClick={onLogout} />
        <Sidebar.Trigger />
      </div>
    </div>
  );
}

/** Em tela pequena o menu vira uma gaveta: precisa de um botão fora dele para abrir. */
function MobileBar() {
  const { isMobile } = useSidebar();
  if (!isMobile) return null;
  return (
    <div className="sticky top-0 z-10 flex items-center gap-3 border-b border-kumo-line bg-kumo-recessed px-4 py-2">
      <Sidebar.Trigger />
      <img src="/logo.png" alt={tr("gr-cyber")} width={278} height={100} className="h-7 w-auto" />
    </div>
  );
}

export default function App() {
  return (
    <TooltipProvider>
      <Toasty>
        <Panel />
      </Toasty>
    </TooltipProvider>
  );
}

function Panel() {
  const toasts = useKumoToastManager();
  const [dark, setDark] = useTheme();
  const [me, setMe] = useState<string>("");
  const [zones, setZones] = useState<Zone[] | null>(null);
  const [zonesError, setZonesError] = useState<string>();
  const [zoneFilter, setZoneFilter] = useState("");
  const [zoneId, setZoneId] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("overview");
  const [page, setPage] = useState<"zone" | "settings" | "api" | "import">("zone");
  const [hours, setHours] = useState(24);
  const [filters, setFilters] = useState<Filters>({});
  const [syncing, setSyncing] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);
  const [investigateIp, setInvestigateIp] = useState("");
  const [budget, setBudget] = useState<BudgetInfo | null>(null);
  const [confirmLogout, setConfirmLogout] = useState(false);
  const [expired, setExpired] = useState(false);
  // "idle_expired": ociosidade de 30min, dá pra confirmar presença. "session_expired": teto de 8h, só logar de novo.
  const [appExpired, setAppExpired] = useState<"idle_expired" | "session_expired" | null>(null);
  const [renewing, setRenewing] = useState(false);
  const [role, setRole] = useState<Me | null>(null);
  const [openIncidentId, setOpenIncidentId] = useState<number | null>(null);

  // Aplica tab/sub/id/page do link do alerta (ver parseDeepLink). Chamado depois de escolher a zona pelo
  // nome, nos dois lugares que fazem isso hoje (carga inicial e retomada após ociosidade).
  const applyDeepLink = useCallback((d: ReturnType<typeof parseDeepLink>) => {
    if (d.page === "settings") { setPage("settings"); return; }
    if (d.tab) {
      if (d.tab === "traffic" && d.sub) { try { sessionStorage.setItem("traffic-hub-tab", d.sub); } catch { /* ok */ } }
      setTab(d.tab);
    }
    if (d.tab === "incidents" && d.id) setOpenIncidentId(d.id);
  }, []);
  const analyst = role?.role !== "viewer";
  const groups = useMemo(() => MODULE_GROUPS.map((g) => ({ ...g, items: g.items.filter((t) => t.value !== "health" || analyst) })), [analyst]);
  // Zona importada por CSV: sem API da Cloudflare, então ficam de fora as telas que dependem dela.
  const CF_ONLY: Tab[] = ["traffic", "rules", "dns", "settings", "posture", "advanced"];

  useEffect(() => {
    const onExpired = () => setExpired(true);
    window.addEventListener("panel:session-expired", onExpired);
    const onAppExpired = (e: Event) => setAppExpired((e as CustomEvent<"idle_expired" | "session_expired">).detail);
    window.addEventListener("panel:app-session-expired", onAppExpired);
    return () => {
      window.removeEventListener("panel:session-expired", onExpired);
      window.removeEventListener("panel:app-session-expired", onAppExpired);
    };
  }, []);

  async function confirmPresence() {
    setRenewing(true);
    try {
      await renewSession();
      setAppExpired(null);
      // Enquanto a ociosidade bloqueava as rotas, qualquer carga em andamento (zonas, orçamento) falhou
      // com 401; repete agora para a tela não ficar presa no erro depois de confirmar presença.
      api<BudgetInfo>("/api/usage").then(setBudget).catch(() => {});
      loadZones().then((z) => {
        if (zoneId || !z.length) return;
        const d = parseDeepLink(location.hash.slice(1));
        const pick = z.find((x) => x.name === d.zoneName) || z[0];
        if (pick) setZoneId(pick.id);
        applyDeepLink(d);
      });
    } catch { /* já passou das 8h: o evento panel:app-session-expired troca para "session_expired" sozinho */ }
    setRenewing(false);
  }

  const loadZones = useCallback(async (fresh = false) => {
    try {
      const z = await api<Zone[]>(fresh ? "/api/zones?fresh=1" : "/api/zones"); // fresh: ignora o cache de 60 s (após importar ou remover zonas)
      setZones(z);
      setZonesError(undefined);
      return z;
    } catch (e) {
      setZonesError((e as Error).message);
      return [];
    }
  }, []);

  useEffect(() => {
    api<Me>("/api/me").then((m) => { setMe(m.email); setMeStore(m); setRole(m); setSession(m.session); }).catch(() => {});
    api<BudgetInfo>("/api/usage").then(setBudget).catch(() => {});
    loadZones().then((z) => {
      const d = parseDeepLink(location.hash.slice(1));
      const pick = z.find((x) => x.name === d.zoneName) || z[0];
      if (pick) setZoneId(pick.id);
      applyDeepLink(d);
    });
  }, [loadZones]); // eslint-disable-line react-hooks/exhaustive-deps

  const zone = useMemo(() => zones?.find((z) => z.id === zoneId) || null, [zones, zoneId]);
  const isCsv = zone?.status === "imported";
  useEffect(() => { if (isCsv && CF_ONLY.includes(tab)) setTab("overview"); }, [isCsv, tab]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (zone) history.replaceState(null, "", `#${encodeURIComponent(zone.name)}`); }, [zone]);

  const selectZone = (id: string) => { setZoneId(id); setFilters({}); setPage("zone"); };
  const goEvents = (f: Filters, h?: number) => { if (h) setHours(h); setFilters((cur) => ({ ...cur, ...f })); setTab("events"); };
  const investigate = (ip: string) => { setInvestigateIp(ip); setTab("ip"); };
  // Busca global: abre a zona onde o termo apareceu, já filtrada.
  const openFromSearch = (id: string, f: Filters, h: number) => { setZoneId(id); setPage("zone"); setHours(h); setFilters(f); setTab("events"); };

  async function sync(scope: "all" | "zone") {
    setSyncing(true);
    try {
      const url = scope === "all" ? "/api/sync" : `/api/zones/${zoneId}/sync`;
      const r = await api<{ message: string }>(url, { method: "POST" });
      markFresh();
      await loadZones();
      api<BudgetInfo>("/api/usage").then(setBudget).catch(() => {});
      setRefreshKey((k) => k + 1);
      setSyncing(false);
      toasts.add({ title: tr("Sincronização"), description: r.message });
    } catch (e) {
      toasts.add({ title: tr("Falha ao sincronizar"), description: (e as Error).message });
      setSyncing(false);
    }
  }

  const visibleZones = (zones || []).filter((z) => !zoneFilter || z.name.toLowerCase().includes(zoneFilter.toLowerCase()));

  return (
    <Sidebar.Provider defaultOpen className="h-full">
      <Sidebar>
        <Sidebar.Header>
          <SidebarBrand />
        </Sidebar.Header>
        <GlobalSearch onOpen={openFromSearch}
          onInvestigate={(id, ip) => { setZoneId(id); setPage("zone"); setInvestigateIp(ip); setTab("ip"); }}
          onIncident={(id) => { setZoneId(id); setPage("zone"); setTab("incidents"); }} />
        <Sidebar.Content>
          <Sidebar.Group>
            <Sidebar.GroupLabel>{tr("Domínios")}</Sidebar.GroupLabel>
            {(zones?.length || 0) > 6 && (
              <div className="px-2 pb-2 group-data-[state=collapsed]/sidebar:hidden">
                <Input size="xs" className="w-full" aria-label={tr("Filtrar domínios")} placeholder={tr("Filtrar…")} value={zoneFilter} onChange={(e) => setZoneFilter(e.target.value)} />
              </div>
            )}
            <Sidebar.Menu>
              {visibleZones.map((z) => (
                <Sidebar.MenuItem key={z.id}>
                  <Sidebar.MenuButton
                    icon={z.events_error || z.config_error ? <WarningCircleIcon className="text-kumo-danger" /> : GlobeIcon}
                    active={page === "zone" && z.id === zoneId}
                    tooltip={z.name}
                    onClick={() => selectZone(z.id)}
                  >
                    <span className="flex min-w-0 flex-1 items-center justify-between gap-2">
                      <span className="truncate">{z.name}</span>
                      <span className="text-xs tabular-nums text-kumo-subtle" title={tr("Eventos nas últimas 24 h")}>{fmtN(z.events_24h)}</span>
                    </span>
                  </Sidebar.MenuButton>
                </Sidebar.MenuItem>
              ))}
            </Sidebar.Menu>
            {zones && zones.length === 0 && (
              <div className="px-2"><Text variant="secondary" size="xs">{tr("Nenhum domínio sincronizado.")}</Text></div>
            )}
          </Sidebar.Group>
          {zone && page === "zone" && groups.map((g) => ({ ...g, items: isCsv ? g.items.filter((m) => !CF_ONLY.includes(m.value)) : g.items })).filter((g) => g.items.length).map((g) => (
            <Sidebar.Group key={g.label}>
              <Sidebar.GroupLabel>{g.label}</Sidebar.GroupLabel>
              <Sidebar.Menu>
                {g.items.map((m) => (
                  <Sidebar.MenuItem key={m.value}>
                    <Sidebar.MenuButton icon={m.icon} active={tab === m.value} tooltip={m.label} onClick={() => setTab(m.value)}>
                      {m.label}
                    </Sidebar.MenuButton>
                  </Sidebar.MenuItem>
                ))}
              </Sidebar.Menu>
            </Sidebar.Group>
          ))}
          {analyst && (
            <Sidebar.Group>
              <Sidebar.GroupLabel>{tr("Painel")}</Sidebar.GroupLabel>
              <Sidebar.Menu>
                <Sidebar.MenuItem>
                  <Sidebar.MenuButton icon={GearSixIcon} active={page === "settings"} tooltip={tr("Configurações do painel")} onClick={() => setPage("settings")}>
                    {tr("Configurações do painel")}
                  </Sidebar.MenuButton>
                </Sidebar.MenuItem>
                {role?.scope !== "restricted" && (
                  <Sidebar.MenuItem>
                    <Sidebar.MenuButton icon={UploadSimpleIcon} active={page === "import"} tooltip={tr("Importar CSV do SIEM")} onClick={() => setPage("import")}>
                      {tr("Importar CSV do SIEM")}
                    </Sidebar.MenuButton>
                  </Sidebar.MenuItem>
                )}
                <Sidebar.MenuItem>
                  <Sidebar.MenuButton icon={CodeIcon} active={page === "api"} tooltip={tr("API (uso por código)")} onClick={() => setPage("api")}>
                    {tr("API (uso por código)")}
                  </Sidebar.MenuButton>
                </Sidebar.MenuItem>
              </Sidebar.Menu>
            </Sidebar.Group>
          )}
        </Sidebar.Content>
        <Sidebar.Footer>
          <SidebarActions me={me} dark={dark} onTheme={() => setDark(!dark)} onLogout={() => setConfirmLogout(true)} />
        </Sidebar.Footer>
      </Sidebar>

      <main className="flex min-w-0 flex-1 flex-col overflow-y-auto">
        <MobileBar />
        <div className={`mx-auto flex w-full flex-col gap-5 px-6 py-6 ${tab === "graph" && page === "zone" ? "max-w-none" : "max-w-[1400px]"}`}>
          {zonesError && <ErrorBanner message={zonesError} />}
          {budget && (budget.ingest !== "full" || !budget.canReport) && (
            <Banner
              variant={budget.ingest === "paused" || !budget.canReport ? "error" : "alert"}
              icon={<WarningCircleIcon weight="fill" />}
              title={!budget.canReport ? tr("Cota diária de leitura do D1 quase no limite") : tr("Coleta em modo {0}", [INGEST_LABEL[budget.ingest]])}
              description={tr("Leituras {0}% · escritas {1}% da cota reservada ao painel. Tudo volta ao normal às 00:00 UTC (21:00 em Brasília). Detalhes na aba Saúde da ingestão.", [(budget.readPct * 100).toFixed(0), (budget.writePct * 100).toFixed(0)])}
            />
          )}

          {page === "settings" && analyst ? <PanelSettings /> : page === "import" && analyst ? <ImportPage onChanged={() => { loadZones(true).then((z) => { if (zoneId && !z.some((x) => x.id === zoneId) && z[0]) setZoneId(z[0].id); }); }} /> : page === "api" ? <ApiDocs /> : !zone ? (
            zones && (
              <Empty
                size="lg"
                icon={<GlobeHemisphereWestIcon size={48} />}
                title={tr("Nenhum domínio ainda")}
                description={tr("Sincronize para buscar as zonas que o token enxerga, ou aguarde o próximo cron.")}
                contents={analyst && role?.scope !== "restricted" ? <Button variant="primary" loading={syncing} icon={<ArrowsClockwiseIcon />} onClick={() => sync("all")}>{tr("Sincronizar tudo")}</Button> : undefined}
              />
            )
          ) : (
            <>
              <header className="flex flex-wrap items-end justify-between gap-4">
                <div className="min-w-0">
                  <Text variant="heading" size="lg" as="h1">{zone.name}</Text>
                  <div className="mt-1.5 flex flex-wrap items-center gap-2">
                    <Badge variant="neutral">{isCsv ? "CSV" : zone.plan || "—"}</Badge>
                    <Badge variant={zone.status === "active" && !zone.paused ? "success" : "warning"} appearance="dot">
                      {zone.paused ? "pausada" : zone.status}
                    </Badge>
                    {isCsv
                      ? <Text variant="secondary" size="sm">{tr("Dados importados de CSV do SIEM · sem coleta da Cloudflare")}</Text>
                      : <Text variant="secondary" size="sm">{tr("Eventos")} {ago(zone.events_last_run)} {tr("· Configuração")} {ago(zone.config_last_run)}</Text>}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Select
                    aria-label={tr("Período")}
                    className="w-36"
                    value={String(hours)}
                    onValueChange={(v) => v && setHours(Number(v))}
                    items={RANGES}
                  />
                  {analyst && isCsv ? (
                    <Button variant="secondary" icon={<UploadSimpleIcon />} onClick={() => setPage("import")}>{tr("Importar CSV")}</Button>
                  ) : analyst ? (
                    <Button variant="secondary" icon={<ArrowsClockwiseIcon />} loading={syncing} onClick={() => sync("zone")}>
                      {tr("Sincronizar")}
                    </Button>
                  ) : <Badge variant="neutral">{tr("Somente leitura")}</Badge>}
                  <SessionClock />
                  <Button variant="ghost" icon={<SignOutIcon />} onClick={() => setConfirmLogout(true)}>{tr("Sair")}</Button>
                </div>
              </header>

              {(zone.events_error || zone.config_error) && (
                <Banner
                  variant={zone.events_error?.startsWith("Lacuna") && !zone.config_error ? "alert" : "error"}
                  icon={<WarningCircleIcon weight="fill" />}
                  title={zone.events_error?.startsWith("Lacuna") && !zone.config_error ? tr("Lacuna na coleta") : tr("Falha na última coleta")}
                  description={[zone.events_error && tr("Eventos: {0}", [zone.events_error]), zone.config_error && tr("Configuração: {0}", [zone.config_error])].filter(Boolean).join(" — ")}
                />
              )}

              <div key={`${zone.id}-${refreshKey}`}>
                {tab === "overview" && <Overview zoneId={zone.id} hours={hours} dark={dark} onFilter={(f) => goEvents(f)} onInvestigate={investigate} />}
                {tab === "incidents" && <Incidents zoneId={zone.id} dark={dark} onInvestigate={investigate} onFilter={goEvents} openId={openIncidentId} />}
                {tab === "events" && <Events zoneId={zone.id} hours={hours} filters={filters} setFilters={setFilters} onInvestigate={investigate} />}
                {tab === "actions" && <Actions zoneId={zone.id} hours={hours} dark={dark} onFilter={(f) => goEvents(f)} />}
                {tab === "explorer" && <Explorer zoneId={zone.id} hours={hours} dark={dark} onInvestigate={investigate} />}
                {tab === "executive" && <Executive />}
                {tab === "targets" && <Targets zoneId={zone.id} hours={hours} onInvestigate={investigate} />}
                {tab === "hunting" && <Hunting zoneId={zone.id} hours={hours} dark={dark} onInvestigate={investigate} />}
                {tab === "ip" && <Investigate ip={investigateIp} setIp={setInvestigateIp} hours={hours} dark={dark} zoneId={zone.id} zoneName={zone.name} />}
                {tab === "timeline" && <Timeline zoneId={zone.id} hours={hours} onInvestigate={investigate} />}
                {tab === "map" && <WorldMap zoneId={zone.id} hours={hours} onInvestigate={investigate} onFilter={goEvents} />}
                {tab === "graph" && <AttackGraph zoneId={zone.id} hours={hours} dark={dark} onInvestigate={investigate} />}
                {tab === "coverage" && <Coverage zoneId={zone.id} hours={hours} dark={dark} />}
                {tab === "trusted" && <TrustedPage canEdit={role?.scope === "all"} />}
                {tab === "soc" && <SocPage zoneId={zone.id} />}
                {tab === "reports" && <Reports zoneId={zone.id} zoneName={zone.name} />}
                {tab === "traffic" && <TrafficHub zoneId={zone.id} zoneName={zone.name} hours={hours} dark={dark} />}
                {tab === "health" && analyst && <Health dark={dark} />}
                {tab === "advanced" && <Advanced zoneId={zone.id} hours={hours} plan={zone.plan} />}
                {tab === "rules" && <Rules zoneId={zone.id} onFilter={goEvents} />}
                {tab === "dns" && <Dns zoneId={zone.id} />}
                {tab === "settings" && <Settings zoneId={zone.id} />}
                {tab === "posture" && <Posture zoneId={zone.id} />}
              </div>

              <footer className="flex items-center gap-2 pt-4 text-kumo-subtle">
                <ShieldCheckIcon />
                <Text variant="secondary" size="xs">{tr("Protegido por Cloudflare Access · dados do D1, coletados pela API da Cloudflare")}</Text>
              </footer>
            </>
          )}
        </div>
      </main>

      <Dialog.Root open={confirmLogout} onOpenChange={setConfirmLogout}>
        <Dialog size="sm" className="p-6">
          <Dialog.Title className="text-lg font-semibold">{tr("Sair do painel?")}</Dialog.Title>
          <Dialog.Description className="mt-2 text-kumo-subtle">
            {tr("A sessão do Cloudflare Access")}{me ? tr(" de {0}", [me]) : ""} {tr("será encerrada. Para voltar, será preciso autenticar de novo.")}
          </Dialog.Description>
          <div className="mt-5 flex justify-end gap-2">
            <Dialog.Close render={(p) => <Button {...p} variant="secondary">{tr("Cancelar")}</Button>} />
            <Button variant="destructive" icon={<SignOutIcon />} onClick={logout}>{tr("Sair")}</Button>
          </div>
        </Dialog>
      </Dialog.Root>

      <Dialog.Root open={expired} onOpenChange={() => { /* não fecha: exige novo login */ }}>
        <Dialog size="sm" className="p-6">
          <div className="flex items-center gap-2"><LockKeyIcon size={20} /><Dialog.Title className="text-lg font-semibold">{tr("Sessão encerrada")}</Dialog.Title></div>
          <Dialog.Description className="mt-2 text-kumo-subtle">
            {tr("Sua sessão do Cloudflare Access expirou ou foi revogada. Entre novamente para continuar.")}
          </Dialog.Description>
          <div className="mt-5 flex justify-end">
            <Button variant="primary" onClick={() => window.location.reload()}>{tr("Entrar novamente")}</Button>
          </div>
        </Dialog>
      </Dialog.Root>

      {/* Teto próprio do painel: 8h desde o login (session_expired) ou 30min de ociosidade (idle_expired). */}
      <Dialog.Root open={appExpired === "idle_expired"} onOpenChange={() => { /* exige confirmar ou sair */ }}>
        <Dialog size="sm" className="p-6">
          <div className="flex items-center gap-2"><HourglassIcon size={20} /><Dialog.Title className="text-lg font-semibold">{tr("Sessão encerrada por inatividade")}</Dialog.Title></div>
          <Dialog.Description className="mt-2 text-kumo-subtle">
            {tr("Você ficou mais de 30 min sem usar o painel. Confirme que ainda está aqui para continuar, ou saia.")}
          </Dialog.Description>
          <div className="mt-5 flex justify-end gap-2">
            <Button variant="secondary" icon={<SignOutIcon />} onClick={logout}>{tr("Sair")}</Button>
            <Button variant="primary" loading={renewing} onClick={confirmPresence}>{tr("Continuar conectado")}</Button>
          </div>
        </Dialog>
      </Dialog.Root>
      <Dialog.Root open={appExpired === "session_expired"} onOpenChange={() => { /* não fecha: exige novo login */ }}>
        <Dialog size="sm" className="p-6">
          <div className="flex items-center gap-2"><LockKeyIcon size={20} /><Dialog.Title className="text-lg font-semibold">{tr("Sessão expirada (8h)")}</Dialog.Title></div>
          <Dialog.Description className="mt-2 text-kumo-subtle">
            {tr("Passaram-se 8h desde o login, o limite do painel. Entre novamente para continuar.")}
          </Dialog.Description>
          <div className="mt-5 flex justify-end">
            <Button variant="primary" icon={<SignOutIcon />} onClick={logout}>{tr("Entrar novamente")}</Button>
          </div>
        </Dialog>
      </Dialog.Root>
    </Sidebar.Provider>
  );
}
