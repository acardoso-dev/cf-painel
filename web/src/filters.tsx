// Filtros em chips, no estilo das listas do Microsoft Sentinel: cada campo vira um chip "Campo: Qualquer ✕";
// clicar abre uma lista com seleção múltipla (e busca), o ✕ volta para "Qualquer" e "Adicionar filtro" mostra os demais campos.

import { useMemo, useState } from "react";
import { Button, Input, Popover } from "@cloudflare/kumo";
import { FunnelIcon, PlusIcon, XIcon } from "@phosphor-icons/react";
import { tr } from "./i18n";

export interface FilterOption { value: string; label?: string; n?: number }
export interface FilterField { key: string; label: string; options: FilterOption[] }
/** Seleção atual: campo → valores escolhidos (vazio = "Qualquer"). */
export type FilterSel = Record<string, string[]>;

const MAX_SHOWN = 5;

function summary(sel: string[], f: FilterField) {
  if (sel.length === 0) return tr("Qualquer");
  const name = (v: string) => f.options.find((o) => o.value === v)?.label || v;
  return sel.length <= 2 ? sel.map(name).join(", ") : `${name(sel[0])} +${sel.length - 1}`;
}

function Chip({ field, sel, onChange }: { field: FilterField; sel: string[]; onChange: (v: string[]) => void }) {
  const [q, setQ] = useState("");
  const active = sel.length > 0;
  const opts = field.options.filter((o) => !q || `${o.label || o.value}`.toLowerCase().includes(q.toLowerCase()));
  const toggle = (v: string) => onChange(sel.includes(v) ? sel.filter((x) => x !== v) : [...sel, v]);
  return (
    <span className={`inline-flex items-center overflow-hidden rounded-full border text-xs ${active ? "border-kumo-brand bg-kumo-brand/10" : "border-kumo-hairline bg-kumo-base"}`}>
      <Popover>
        <Popover.Trigger render={<button type="button" className="cursor-pointer px-3 py-1.5 text-left hover:bg-kumo-control" />}>
          <span className="text-kumo-subtle">{field.label}: </span>
          <span className={active ? "font-medium" : ""}>{summary(sel, field)}</span>
        </Popover.Trigger>
        <Popover.Content className="w-64 p-2">
          {field.options.length > 8 && (
            <Input size="xs" className="mb-2 w-full" aria-label={tr("Buscar…")} placeholder={tr("Buscar…")} value={q} onChange={(e) => setQ(e.target.value)} />
          )}
          <div className="max-h-64 overflow-y-auto">
            {opts.length === 0 ? <div className="px-2 py-1 text-sm text-kumo-subtle">{tr("Sem valores.")}</div> : opts.map((o) => (
              <label key={o.value} className="flex cursor-pointer items-center gap-2 rounded px-2 py-1 text-sm hover:bg-kumo-control">
                <input type="checkbox" className="h-4 w-4 accent-[var(--color-kumo-brand,#0051c3)]" checked={sel.includes(o.value)} onChange={() => toggle(o.value)} />
                <span className="min-w-0 flex-1 truncate" title={o.label || o.value}>{o.label || o.value}</span>
                {o.n != null && <span className="tabular-nums text-xs text-kumo-subtle">{o.n}</span>}
              </label>
            ))}
          </div>
          {active && <Button size="xs" variant="ghost" className="mt-2" onClick={() => onChange([])}>{tr("Limpar")}</Button>}
        </Popover.Content>
      </Popover>
      {active && (
        <button type="button" aria-label={tr("Remover filtro")} title={tr("Remover filtro")} onClick={() => onChange([])}
          className="cursor-pointer border-l border-kumo-brand/30 px-2 py-1.5 hover:bg-kumo-control"><XIcon size={12} /></button>
      )}
    </span>
  );
}

export function FilterBar({ fields, value, onChange }: { fields: FilterField[]; value: FilterSel; onChange: (v: FilterSel) => void }) {
  const [extra, setExtra] = useState<string[]>([]);
  const keys = fields.map((f) => f.key);
  const shown = useMemo(() => {
    const s = new Set<string>([...keys.slice(0, MAX_SHOWN), ...extra, ...keys.filter((k) => (value[k] || []).length > 0)]);
    return keys.filter((k) => s.has(k));
  }, [keys.join("|"), extra.join("|"), JSON.stringify(value)]);
  const hidden = fields.filter((f) => !shown.includes(f.key));
  const any = Object.values(value).some((v) => v.length > 0);
  if (fields.length === 0) return null;
  const set = (k: string, v: string[]) => { const n = { ...value }; if (v.length) n[k] = v; else delete n[k]; onChange(n); };
  return (
    <div className="flex flex-wrap items-center gap-2">
      <FunnelIcon className="text-kumo-subtle" />
      {fields.filter((f) => shown.includes(f.key)).map((f) => (
        <Chip key={f.key} field={f} sel={value[f.key] || []} onChange={(v) => set(f.key, v)} />
      ))}
      {hidden.length > 0 && (
        <Popover>
          <Popover.Trigger render={<Button size="xs" variant="ghost" icon={<PlusIcon />} />}>{tr("Adicionar filtro")}</Popover.Trigger>
          <Popover.Content className="w-52 p-2">
            {hidden.map((f) => (
              <button key={f.key} type="button" className="block w-full cursor-pointer rounded px-2 py-1 text-left text-sm hover:bg-kumo-control"
                onClick={() => setExtra([...extra, f.key])}>{f.label}</button>
            ))}
          </Popover.Content>
        </Popover>
      )}
      {any && <Button size="xs" variant="ghost" onClick={() => onChange({})}>{tr("Limpar tudo")}</Button>}
    </div>
  );
}
