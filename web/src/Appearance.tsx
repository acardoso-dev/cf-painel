// Aparência dos relatórios: logo (R2 privado) e fonte do Google Fonts. Aba de "Configurações do painel".

import { useEffect, useRef, useState } from "react";
import { Banner, Button, Input, LayerCard, Select, Text, useKumoToastManager } from "@cloudflare/kumo";
import { InfoIcon, TrashIcon, UploadSimpleIcon } from "@phosphor-icons/react";
import { api, fmtDt, markFresh } from "./lib";
import { ErrorBanner, Loading, useApi } from "./ui";
import { tr } from "./i18n";

interface Branding {
  storage: boolean;
  logo: { mime: string; size: number; sha256: string; updated_at: string; updated_by: string } | null;
  font: { family: string; weights: number[]; choices: string[] };
  maxLogoBytes: number;
}

const googleCss = (family: string) => `https://fonts.googleapis.com/css2?family=${encodeURIComponent(family).replace(/%20/g, "+")}:wght@400;700&display=swap`;
const FAMILY_RE = /^[A-Za-z][A-Za-z0-9 ]{1,39}$/;

/** Carrega a fonte escolhida do Google Fonts só para a pré-visualização desta tela. */
function useGoogleFont(family: string) {
  useEffect(() => {
    if (!FAMILY_RE.test(family)) return;
    const link = document.createElement("link");
    link.rel = "stylesheet"; link.href = googleCss(family);
    document.head.appendChild(link);
    return () => { link.remove(); };
  }, [family]);
}

export function Appearance({ canEdit }: { canEdit: boolean }) {
  const toast = useKumoToastManager();
  const [reload, setReload] = useState(0);
  const { data, error, loading } = useApi(() => api<Branding>("/api/settings/branding"), [reload]);
  const [family, setFamily] = useState("");
  const [busy, setBusy] = useState("");
  const file = useRef<HTMLInputElement>(null);
  useEffect(() => { if (data) setFamily(data.font.family); }, [data]);
  useGoogleFont(family);

  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;
  const fail = (title: string, e: unknown) => toast.add({ title, description: (e as Error).message, variant: "error" });
  const done = (title: string) => { markFresh(); setReload((n) => n + 1); toast.add({ title, variant: "success" }); };

  const upload = async (f: File | undefined) => {
    if (!f) return;
    if (f.size > data.maxLogoBytes) return fail(tr("Não foi possível enviar a logo"), new Error(tr("A logo passa de {0} MB.", [data.maxLogoBytes / 1024 / 1024])));
    setBusy("logo");
    try { await api("/api/settings/logo", { method: "POST", body: f, headers: { "Content-Type": f.type || "application/octet-stream" } }); done(tr("Logo atualizada")); }
    catch (e) { fail(tr("Não foi possível enviar a logo"), e); } finally { setBusy(""); if (file.current) file.current.value = ""; }
  };
  const removeLogo = async () => {
    setBusy("logo");
    try { await api("/api/settings/logo", { method: "DELETE" }); done(tr("Logo removida")); }
    catch (e) { fail(tr("Não foi possível remover a logo"), e); } finally { setBusy(""); }
  };
  const saveFont = async () => {
    setBusy("font");
    try { await api("/api/settings/font", { method: "PUT", body: JSON.stringify({ family: family.trim() }), headers: { "Content-Type": "application/json" } }); done(family.trim() ? tr("Fonte atualizada") : tr("Fonte padrão restaurada")); }
    catch (e) { fail(tr("Não foi possível usar a fonte"), e); } finally { setBusy(""); }
  };
  const items: Record<string, string> = { "": tr("Padrão (Helvetica)"), ...Object.fromEntries(data.font.choices.map((c) => [c, c])) };
  const preview = FAMILY_RE.test(family) ? `'${family}', sans-serif` : "Helvetica, Arial, sans-serif";

  return (
    <div className="flex flex-col gap-4">
      {!data.storage && <Banner icon={<InfoIcon />} variant="alert" description={tr("O armazenamento R2 não está configurado (binding REPORTS no wrangler.toml). Sem ele a logo não pode ser guardada e os relatórios não são salvos.")} />}
      <LayerCard>
        <LayerCard.Secondary>{tr("Logo do relatório")}</LayerCard.Secondary>
        <LayerCard.Primary className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-4">
            <div className="flex h-24 w-48 items-center justify-center rounded-md border border-kumo-line bg-white p-2">
              {data.logo
                ? <img src={`/api/settings/logo?v=${data.logo.sha256.slice(0, 12)}`} alt={tr("Logo do relatório")} className="max-h-full max-w-full object-contain" />
                : <Text variant="secondary" size="xs">{tr("Sem logo")}</Text>}
            </div>
            <div className="flex flex-col gap-2">
              <input ref={file} type="file" accept="image/png,image/jpeg" className="hidden" onChange={(e) => upload(e.target.files?.[0])} />
              <div className="flex gap-2">
                <Button icon={<UploadSimpleIcon />} loading={busy === "logo"} disabled={!canEdit || !data.storage || !!busy} onClick={() => file.current?.click()}>{data.logo ? tr("Substituir") : tr("Enviar logo")}</Button>
                {data.logo && <Button variant="secondary-destructive" icon={<TrashIcon />} disabled={!canEdit || !!busy} onClick={removeLogo}>{tr("Remover")}</Button>}
              </div>
              <Text variant="secondary" size="xs">{tr("PNG ou JPEG, até {0} MB. SVG e WEBP não são aceitos. Aparece na capa do PDF.", [data.maxLogoBytes / 1024 / 1024])}</Text>
              {data.logo && <Text variant="secondary" size="xs">{tr("Enviada por {0} em {1}", [data.logo.updated_by, fmtDt(data.logo.updated_at)])}</Text>}
            </div>
          </div>
        </LayerCard.Primary>
      </LayerCard>

      <LayerCard>
        <LayerCard.Secondary>{tr("Fonte do relatório (Google Fonts)")}</LayerCard.Secondary>
        <LayerCard.Primary className="flex flex-col gap-3">
          <div className="grid max-w-xl grid-cols-1 gap-3 md:grid-cols-2">
            <Select label={tr("Fonte")} value={items[family] !== undefined ? family : ""} disabled={!canEdit} items={items} onValueChange={(v) => setFamily(String(v))} />
            <Input label={tr("Ou outro nome do Google Fonts")} value={family} disabled={!canEdit} placeholder="Source Sans 3" onChange={(e) => setFamily(e.target.value)} />
          </div>
          <div className="rounded-md border border-kumo-line p-3" style={{ fontFamily: preview }}>
            <div style={{ fontWeight: 700, fontSize: 18 }}>{tr("Relatório Semanal de Segurança do WAF")}</div>
            <div style={{ fontSize: 13 }}>{tr("Os números contam eventos de segurança registrados pelo WAF. 0123456789")}</div>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="primary" loading={busy === "font"} disabled={!canEdit || !!busy || family.trim() === data.font.family} onClick={saveFont}>{tr("Salvar fonte")}</Button>
            <Text variant="secondary" size="xs">{tr("O servidor baixa a fonte do Google Fonts ao gerar o PDF e guarda em cache. Se não conseguir, o PDF sai em Helvetica. Pesos usados: 400 e 700.")}</Text>
          </div>
          {!canEdit && <Text variant="secondary" size="xs">{tr("Só quem vê todas as zonas pode alterar a aparência dos relatórios.")}</Text>}
        </LayerCard.Primary>
      </LayerCard>
    </div>
  );
}
