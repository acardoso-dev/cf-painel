import { api, qs } from "./lib";
import { ErrorBanner, Loading, Section, useApi } from "./ui";
import { SankeyFlow, type SankeyData } from "./charts";
import { tr } from "./i18n";

const TITLES: Record<string, { title: string; description: string }> = {
  origin: {
    title: tr("Fluxo: origem → alvo → desfecho"),
    description: tr("De onde vêm os eventos (país e ASN), qual host atingem e como terminaram. Vermelho = passou e a origem respondeu 2xx."),
  },
  technique: {
    title: tr("Fluxo: técnica MITRE → host → desfecho"),
    description: tr("Onde cada técnica de ataque bateu e se foi mitigada. Os ramos vermelhos e laranja são os passes."),
  },
  product: {
    title: tr("Fluxo: produto → ação → resposta da origem"),
    description: tr("Qual mecanismo da Cloudflare agiu, o que fez e o que de fato chegou à origem."),
  },
};

export function FlowSection({ zoneId, hours, dark, kind }: { zoneId: string; hours: number; dark: boolean; kind: "origin" | "technique" | "product" }) {
  const { data, error, loading } = useApi(
    () => api<SankeyData>(`/api/zones/${zoneId}/sankey${qs({ kind, hours })}`),
    [zoneId, hours, kind],
  );
  const t = TITLES[kind];
  return (
    <Section title={t.title} description={t.description}>
      {error ? <ErrorBanner message={error} /> : loading && !data ? <Loading /> : data ? <SankeyFlow data={data} dark={dark} /> : null}
    </Section>
  );
}
