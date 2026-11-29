import { useState } from "react";
import { Badge, Banner, Button, Text } from "@cloudflare/kumo";
import { GlobeHemisphereWestIcon } from "@phosphor-icons/react";
import { api, fmtDt, fmtN } from "./lib";
import { Mono, Section, useAnalyst } from "./ui";

interface IpIntel {
  ip: string; fetchedAt: string; cached: boolean; errors: { intel?: string; radar?: string };
  intel: null | { asn: number | null; asnName: string | null; country: string | null; type: string | null; risks: { id: number; name: string }[] };
  radar: null | { asn: number | null; asnName: string | null; orgName: string | null; country: string | null; countryName: string | null };
}
interface AsnIntel {
  asn: number; fetchedAt: string; cached: boolean; errors: { intel?: string; radar?: string };
  intel: null | { description: string | null; country: string | null; type: string | null };
  radar: null | { name: string | null; orgName: string | null; country: string | null; countryName: string | null; website: string | null; aka: string | null; estimatedUsers: number | null };
}

const Row = ({ k, v }: { k: string; v: React.ReactNode }) => (
  <div className="flex gap-2 text-sm"><span className="w-36 shrink-0 text-kumo-subtle">{k}</span><span className="min-w-0 break-words">{v ?? "—"}</span></div>
);

/** Enriquecimento sob demanda (Intel + Radar da Cloudflare). Só consulta quando o analista pede, e o resultado fica 24 h em cache. */
export function IntelCard({ ip, knownAsn }: { ip: string; knownAsn?: string | null }) {
  const analyst = useAnalyst();
  const [state, setState] = useState<{ ip?: IpIntel; asn?: AsnIntel; error?: string; loading: boolean }>({ loading: false });
  if (!analyst) return null;

  const run = async (refresh: boolean) => {
    setState((s) => ({ ...s, loading: true, error: undefined }));
    try {
      const r = refresh ? "?refresh=1" : "";
      const i = await api<IpIntel>(`/api/intel/ip/${encodeURIComponent(ip)}${r}`);
      const n = i.intel?.asn ?? i.radar?.asn ?? (knownAsn ? Number(knownAsn) : null);
      const a = n ? await api<AsnIntel>(`/api/intel/asn/${n}${r}`).catch(() => undefined) : undefined;
      setState({ ip: i, asn: a, loading: false });
    } catch (e) { setState({ loading: false, error: (e as Error).message }); }
  };

  const { ip: i, asn: a } = state;
  const bothFailed = i && i.errors.intel && i.errors.radar;
  return (
    <Section title={<span className="inline-flex items-center gap-2"><GlobeHemisphereWestIcon size={16} />Intel e Radar da Cloudflare</span>}
      description="Reputação, tipo de risco, organização e usuários estimados do IP e do ASN. Consulta sob demanda; o resultado fica 24 h em cache."
      right={
        <div className="flex items-center gap-2">
          {i && <Text variant="secondary" size="xs">{i.cached ? "do cache" : "consulta nova"} · {fmtDt(i.fetchedAt)}</Text>}
          <Button size="sm" variant={i ? "secondary" : "primary"} loading={state.loading} onClick={() => run(!!i)}>{i ? "Atualizar" : "Enriquecer"}</Button>
        </div>
      }>
      {state.error && <Banner variant="error" title="Falha na consulta" description={state.error} />}
      {!i && !state.error && <Text variant="secondary" size="sm">Clique em Enriquecer para consultar este IP{knownAsn ? ` e o AS${knownAsn}` : ""}.</Text>}
      {bothFailed && <Banner variant="alert" title="Nenhuma fonte respondeu"
        description={`Intel: ${i.errors.intel} Radar: ${i.errors.radar} Confira as permissões Intel e Radar (leitura) no token.`} />}
      {i && !bothFailed && (
        <div className="grid gap-6 md:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <Text variant="heading" size="lg">IP <Mono>{i.ip}</Mono></Text>
            {i.intel ? (
              <>
                <Row k="Tipo (Intel)" v={i.intel.type} />
                <Row k="País (Intel)" v={i.intel.country} />
                <Row k="Risco" v={i.intel.risks.length ? <span className="flex flex-wrap gap-1">{i.intel.risks.map((r) => <Badge key={r.id} variant="red">{r.name}</Badge>)}</span> : <Badge variant="green">sem categoria de risco</Badge>} />
              </>
            ) : i.errors.intel ? <Text variant="secondary" size="xs">Intel: {i.errors.intel}</Text> : null}
            {i.radar ? (
              <>
                <Row k="Organização (Radar)" v={i.radar.orgName || i.radar.asnName} />
                <Row k="País (Radar)" v={i.radar.countryName || i.radar.country} />
              </>
            ) : i.errors.radar ? <Text variant="secondary" size="xs">Radar: {i.errors.radar}</Text> : null}
          </div>
          <div className="flex flex-col gap-1.5">
            <Text variant="heading" size="lg">ASN {a ? <Mono>AS{a.asn}</Mono> : ""}</Text>
            {a ? (
              <>
                <Row k="Nome" v={a.radar?.name || a.intel?.description} />
                <Row k="Organização" v={a.radar?.orgName} />
                <Row k="Também conhecido" v={a.radar?.aka} />
                <Row k="País" v={a.radar?.countryName || a.intel?.country || a.radar?.country} />
                <Row k="Tipo" v={a.intel?.type} />
                <Row k="Usuários estimados" v={a.radar?.estimatedUsers != null ? fmtN(a.radar.estimatedUsers) : null} />
                <Row k="Site" v={a.radar?.website} />
                {a.errors.intel && !a.intel && <Text variant="secondary" size="xs">Intel: {a.errors.intel}</Text>}
                {a.errors.radar && !a.radar && <Text variant="secondary" size="xs">Radar: {a.errors.radar}</Text>}
              </>
            ) : <Text variant="secondary" size="sm">ASN não identificado para este IP.</Text>}
          </div>
        </div>
      )}
    </Section>
  );
}
