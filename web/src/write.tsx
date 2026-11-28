// Peças compartilhadas pelas edições na Cloudflare: catálogo, confirmação e diálogo de regra de IP.

import { useEffect, useState, type ReactNode } from "react";
import { Banner, Button, Dialog, Input, Select, Text, useKumoToastManager } from "@cloudflare/kumo";
import { WarningIcon } from "@phosphor-icons/react";
import { api, markFresh } from "./lib";
import { useAnalyst } from "./ui";

export interface Catalog {
  enabled: boolean;
  separateToken: boolean;
  maxPerHour: number;
  ipModes: string[];
  ipTargets: string[];
  wafActions: string[];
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
  block: "Bloquear", managed_challenge: "Desafio gerenciado", js_challenge: "Desafio JS", challenge: "Desafio interativo",
  whitelist: "Permitir (allowlist)", log: "Só registrar (log)",
};
export const TARGET_PT: Record<string, string> = { ip: "IP", ip_range: "Faixa de IP", asn: "ASN", country: "País" };

/** Chama a API de escrita, força dados frescos e avisa por toast. */
export function useWrite() {
  const toasts = useKumoToastManager();
  return async (path: string, method: "POST" | "PATCH" | "PUT" | "DELETE", body?: unknown) => {
    const r = await api<{ message?: string }>(path, {
      method, body: body === undefined ? undefined : JSON.stringify(body), headers: { "Content-Type": "application/json" },
    });
    markFresh();
    toasts.add({ title: "Alteração aplicada", description: r.message || "Feito." });
    return r;
  };
}

/** Diálogo de confirmação com antes → depois. */
export function Confirm({ open, onOpenChange, title, children, confirmLabel = "Aplicar", danger, onConfirm }: {
  open: boolean; onOpenChange: (o: boolean) => void; title: string; children: ReactNode;
  confirmLabel?: string; danger?: boolean; onConfirm: () => Promise<unknown>;
}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  useEffect(() => { if (open) setErr(undefined); }, [open]);
  return (
    <Dialog.Root open={open} onOpenChange={(o) => !busy && onOpenChange(o)}>
      <Dialog size="sm" className="p-6">
        <Dialog.Title className="text-lg font-semibold">{title}</Dialog.Title>
        <div className="mt-3 flex flex-col gap-3 text-sm">{children}</div>
        <Text variant="secondary" size="xs">A alteração vai direto para a Cloudflare e fica registrada na auditoria.</Text>
        {err && <div className="mt-3"><Banner variant="error" icon={<WarningIcon weight="fill" />} title="Não aplicado" description={err} /></div>}
        <div className="mt-5 flex justify-end gap-2">
          <Dialog.Close render={(p) => <Button {...p} variant="secondary" disabled={busy}>Cancelar</Button>} />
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
  const [mode, setMode] = useState("block");
  const [target, setTarget] = useState("ip");
  const [value, setValue] = useState("");
  const [notes, setNotes] = useState("");
  const [hours, setHours] = useState("24");
  useEffect(() => {
    if (!open) return;
    setMode(initial?.mode || "block"); setTarget(initial?.target || "ip");
    setValue(initial?.value || ""); setNotes(initial?.notes || ""); setHours("24");
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  const modes = Object.fromEntries((c?.ipModes || ["block"]).map((m) => [m, MODE_PT[m] || m]));
  const targets = Object.fromEntries((c?.ipTargets || ["ip"]).map((t) => [t, TARGET_PT[t] || t]));
  const ph: Record<string, string> = { ip: "203.0.113.10", ip_range: "203.0.113.0/24", asn: "AS64500", country: "CN" };
  return (
    <Confirm open={open} onOpenChange={onOpenChange} title={`Nova regra de IP${zoneName ? ` em ${zoneName}` : ""}`}
      confirmLabel={MODE_PT[mode] || "Criar"} danger={mode === "block"}
      onConfirm={async () => {
        await write(`/api/zones/${zoneId}/write/ip-rules`, "POST", {
          mode, target, value, notes, expires_hours: hours === "0" ? null : Number(hours), incident_id: incidentId,
        });
        onDone?.();
      }}>
      <div className="grid grid-cols-2 gap-3">
        <Select label="Ação" value={mode} onValueChange={(v) => setMode(String(v))} items={modes} />
        <Select label="Alvo" value={target} onValueChange={(v) => setTarget(String(v))} items={targets} />
      </div>
      <Input label="Valor" value={value} placeholder={ph[target]} onChange={(e) => setValue(e.target.value)} />
      <Select label="Validade" value={hours} onValueChange={(v) => setHours(String(v))}
        items={{ "1": "1 hora", "24": "24 horas", "168": "7 dias", "720": "30 dias", "2160": "90 dias", "0": "Sem validade" }} />
      <Input label="Nota" value={notes} placeholder="Motivo, ticket, incidente…" onChange={(e) => setNotes(e.target.value)} />
      {target === "country" && mode === "block" && (
        <Banner variant="alert" icon={<WarningIcon weight="fill" />} title="Bloqueio de país inteiro"
          description="Confirme que nenhum usuário legítimo acessa o site a partir desse país." />
      )}
    </Confirm>
  );
}

/** Aviso padrão quando a edição está desligada ou o usuário é leitor. */
export function WriteHint() {
  const { can, catalog, analyst } = useCanWrite();
  if (can || !catalog) return null;
  return (
    <Text variant="secondary" size="xs">
      {!analyst ? "Somente leitura: seu perfil não permite alterações." :
        "Edição na Cloudflare desligada (ALLOW_WRITE no wrangler.toml). Veja Configurações do painel → Edição na Cloudflare."}
    </Text>
  );
}
