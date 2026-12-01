// Peças pequenas reutilizadas pelas abas, todas montadas sobre componentes e tokens do Kumo.

import { TrustedBadge } from "./Trusted";
import { useEffect, useMemo, useState, useSyncExternalStore, type ReactNode } from "react";
import { Badge, Banner, Input, LayerCard, Loader, Table, Text } from "@cloudflare/kumo";
import { WarningCircleIcon } from "@phosphor-icons/react";
import { actionClass, fmtN, getMe, subscribeMe, type KeyCount } from "./lib";
import { tr } from "./i18n";
import { FilterBar, type FilterField, type FilterSel } from "./filters";

/** true quando o usuário pode alterar (sincronizar, triagem, vereditos). */
export const useAnalyst = () => useSyncExternalStore(subscribeMe, () => getMe()?.role !== "viewer");

type BadgeVariant = React.ComponentProps<typeof Badge>["variant"];

const ACTION_VARIANT: Record<string, BadgeVariant> = {
  block: "red", challenge: "orange", allow: "green", log: "blue", other: "purple",
};

export function ActionBadge({ action }: { action: string | null | undefined }) {
  return <Badge variant={ACTION_VARIANT[actionClass(action)]}>{action || "—"}</Badge>;
}

/** Hook simples para carregar dados de uma URL da API. */
export function useApi<T>(load: () => Promise<T>, deps: unknown[]) {
  const [state, setState] = useState<{ data?: T; error?: string; loading: boolean }>({ loading: true });
  useEffect(() => {
    let alive = true;
    setState((s) => ({ ...s, loading: true, error: undefined }));
    load()
      .then((data) => alive && setState({ data, loading: false }))
      .catch((e: Error) => alive && setState({ error: e.message, loading: false }));
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return state;
}

export function Loading() {
  return (
    <div className="flex items-center justify-center gap-3 py-16 text-kumo-subtle">
      <Loader /> <Text variant="secondary">{tr("Carregando…")}</Text>
    </div>
  );
}

export function ErrorBanner({ message }: { message: string }) {
  return <Banner variant="error" icon={<WarningCircleIcon weight="fill" />} title={tr("Erro")} description={message} />;
}

export function Kpi({ label, value, sub }: { label: string; value: ReactNode; sub?: ReactNode }) {
  return (
    <LayerCard>
      <LayerCard.Secondary>{label}</LayerCard.Secondary>
      <LayerCard.Primary>
        <div className="text-3xl font-semibold tabular-nums text-kumo-strong">{value}</div>
        {sub ? <Text variant="secondary" size="sm">{sub}</Text> : null}
      </LayerCard.Primary>
    </LayerCard>
  );
}

/** Lista "top N" com barra proporcional — clicar em um item aplica o filtro correspondente. */
export function BarList({
  title, rows, onPick, label, sub,
}: {
  title: string;
  rows: KeyCount[];
  onPick?: (key: string) => void;
  label?: (r: KeyCount) => ReactNode;
  sub?: (r: KeyCount) => ReactNode;
}) {
  const max = Math.max(1, ...rows.map((r) => r.n));
  return (
    <LayerCard className="h-full">
      <LayerCard.Secondary>{title}</LayerCard.Secondary>
      <LayerCard.Primary>
        {rows.length === 0 ? (
          <Text variant="secondary" size="sm">{tr("Sem dados no período.")}</Text>
        ) : (
          <ul className="flex flex-col gap-1.5">
            {rows.map((r) => (
              <li key={r.key}>
                <button
                  type="button"
                  disabled={!onPick}
                  onClick={() => onPick?.(r.key)}
                  title={String(r.key)}
                  className="group grid w-full grid-cols-[minmax(0,1fr)_auto] items-center gap-3 text-left enabled:cursor-pointer"
                >
                  <span className="relative min-w-0 overflow-hidden rounded-md px-2 py-1">
                    <span
                      className="absolute inset-y-0 left-0 rounded-md bg-kumo-brand/15 transition-colors group-hover:bg-kumo-brand/25"
                      style={{ width: `${(r.n / max) * 100}%` }}
                    />
                    <span className="relative flex min-w-0 items-center gap-2 text-sm">
                      <span className="truncate">{label ? label(r) : r.key}</span>
                      {sub ? <span className="truncate text-xs text-kumo-subtle">{sub(r)}</span> : null}
                    </span>
                  </span>
                  <span className="text-sm tabular-nums text-kumo-subtle">{fmtN(r.n)}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </LayerCard.Primary>
    </LayerCard>
  );
}

export function Mono({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <span className={`font-mono text-[13px] ${className}`}>{children}</span>;
}

// ------------------------------------------------------------------ tabelas e seções genéricas

export interface Col<T> {
  key: string;
  label: ReactNode;
  render?: (r: T) => ReactNode;
  num?: boolean;
  className?: string;
  /** Texto usado na busca (padrão: valor do campo). */
  text?: (r: T) => string;
  /** false = não oferece filtro nesta coluna (por padrão, colunas com poucos valores repetidos ganham um chip). */
  filter?: boolean;
}

/** Seção padrão: LayerCard com título, descrição opcional e ação à direita. */
export function Section({ title, description, right, children, flush }: {
  title: ReactNode; description?: ReactNode; right?: ReactNode; children: ReactNode; flush?: boolean;
}) {
  return (
    <LayerCard>
      <LayerCard.Secondary className="flex flex-wrap items-center justify-between gap-2">
        <span>{title}</span>
        {right}
      </LayerCard.Secondary>
      <LayerCard.Primary className={flush ? "p-0" : ""}>
        {description ? <div className={flush ? "px-4 pt-3" : "mb-3"}><Text variant="secondary" size="sm">{description}</Text></div> : null}
        {children}
      </LayerCard.Primary>
    </LayerCard>
  );
}

/** Tabela Kumo com busca opcional e linhas clicáveis. */
export function DataTable<T extends Record<string, any>>({
  rows, cols, empty = tr("Sem dados no período."), search, onRow, max = 200,
}: {
  rows: T[]; cols: Col<T>[]; empty?: string; search?: boolean; onRow?: (r: T) => void; max?: number;
}) {
  const [q, setQ] = useState("");
  const [sel, setSel] = useState<FilterSel>({});
  const val = (c: Col<T>, r: T) => (c.text ? c.text(r) : String(r[c.key] ?? "")).trim();
  // Colunas "categóricas": poucos valores distintos e com repetição viram chips de filtro (seleção múltipla).
  const fields = useMemo<FilterField[]>(() => {
    if (rows.length < 3) return [];
    const out: FilterField[] = [];
    for (const c of cols) {
      if (c.num || c.filter === false) continue;
      const counts = new Map<string, number>();
      for (const r of rows) { const v = val(c, r); if (v) counts.set(v, (counts.get(v) || 0) + 1); }
      if (counts.size < 2 || counts.size > 25 || counts.size >= rows.length || (rows.length >= 12 && counts.size > rows.length * 0.6)) continue;
      out.push({
        key: c.key,
        label: typeof c.label === "string" ? c.label : c.key,
        options: [...counts.entries()].sort((x, y) => y[1] - x[1]).map(([value, n]) => ({ value, n })),
      });
    }
    return out;
  }, [rows, cols]);
  const active = Object.entries(sel).filter(([k, v]) => v.length && fields.some((f) => f.key === k));
  const filtered = rows.filter((r) =>
    active.every(([k, v]) => { const c = cols.find((x) => x.key === k)!; return v.includes(val(c, r)); }) &&
    (!q || cols.some((c) => val(c, r).toLowerCase().includes(q.toLowerCase()))));
  return (
    <div>
      {search && rows.length > 5 && (
        <div className="max-w-sm px-4 pt-3">
          <Input size="xs" className="w-full" aria-label={tr("Buscar na tabela")} placeholder={tr("Buscar…")} value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
      )}
      {fields.length > 0 && <div className="px-4 pt-3"><FilterBar fields={fields} value={sel} onChange={setSel} /></div>}
      {filtered.length === 0 ? (
        <div className="px-4 py-4"><Text variant="secondary" size="sm">{empty}</Text></div>
      ) : (
        <div className="overflow-x-auto">
          <Table>
            <Table.Header>
              <Table.Row>
                {cols.map((c) => <Table.Head key={c.key} className={c.num ? "text-right" : ""}>{c.label}</Table.Head>)}
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {filtered.slice(0, max).map((r, i) => (
                <Table.Row key={i} className={onRow ? "cursor-pointer" : ""} onClick={onRow ? () => onRow(r) : undefined}>
                  {cols.map((c) => (
                    <Table.Cell key={c.key} className={`${c.num ? "text-right tabular-nums" : ""} ${c.className || ""}`}>
                      {c.render ? c.render(r) : (r[c.key] ?? "—")}
                    </Table.Cell>
                  ))}
                </Table.Row>
              ))}
            </Table.Body>
          </Table>
        </div>
      )}
    </div>
  );
}

const SEV_VARIANT: Record<string, BadgeVariant> = { "Crítica": "red", "Alta": "orange", "Média": "warning", "Baixa": "neutral" };
export function SeverityBadge({ s }: { s: string }) {
  return <Badge variant={SEV_VARIANT[s] || "neutral"}>{tr(s)}</Badge>;
}

/** Número com fundo proporcional (heatmap simples, como no workbook). */
export function Heat({ n, max, tone = "danger" }: { n: number | null | undefined; max: number; tone?: "danger" | "brand" | "warning" }) {
  const v = Number(n || 0);
  if (!v) return <span className="tabular-nums text-kumo-subtle">0</span>;
  const pct = Math.min(1, v / Math.max(1, max));
  const bg = tone === "danger" ? "var(--color-kumo-danger, #e5484d)" : tone === "warning" ? "var(--color-kumo-warning, #f5a524)" : "var(--color-kumo-brand, #0051c3)";
  return (
    <span className="inline-block min-w-12 rounded px-1.5 py-0.5 text-right tabular-nums"
      style={{ background: `color-mix(in srgb, ${bg} ${Math.round(15 + pct * 60)}%, transparent)` }}>
      {fmtN(v)}
    </span>
  );
}

export function IpLink({ ip, onInvestigate }: { ip: string | null | undefined; onInvestigate?: (ip: string) => void }) {
  if (!ip) return <span>—</span>;
  if (!onInvestigate) return <><Mono>{ip}</Mono><TrustedBadge ip={ip} /></>;
  return (
    <>
      <button type="button" className="cursor-pointer font-mono text-[13px] text-kumo-link hover:underline"
        onClick={(e) => { e.stopPropagation(); onInvestigate(ip); }} title={tr("Investigar este IP")}>
        {ip}
      </button>
      <TrustedBadge ip={ip} />
    </>
  );
}

export const pct = (a: number | null | undefined, b: number | null | undefined) =>
  b ? `${((Number(a || 0) / Number(b)) * 100).toFixed(1)}%` : "—";
