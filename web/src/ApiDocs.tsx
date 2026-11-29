// Página "API": documentação de uso do painel por código (curl, Python e JavaScript).

import { useState, type ReactNode } from "react";
import { Badge, Banner, Button, LayerCard, Table, Tabs, Text } from "@cloudflare/kumo";
import { CheckIcon, CopyIcon, InfoIcon } from "@phosphor-icons/react";
import { Mono } from "./ui";

const BASE = typeof window !== "undefined" ? window.location.origin : "https://waf.exemplo.com";

function Code({ code }: { code: string }) {
  const [ok, setOk] = useState(false);
  return (
    <div className="relative">
      <pre className="overflow-x-auto rounded-md bg-kumo-recessed px-4 py-3 pr-12 font-mono text-[12.5px] leading-relaxed text-kumo-default">{code}</pre>
      <div className="absolute right-1.5 top-1.5">
        <Button size="xs" variant="ghost" shape="square" aria-label="Copiar" icon={ok ? <CheckIcon /> : <CopyIcon />}
          onClick={() => { navigator.clipboard?.writeText(code).then(() => { setOk(true); setTimeout(() => setOk(false), 1500); }).catch(() => {}); }} />
      </div>
    </div>
  );
}

/** Mesmo exemplo em três linguagens. */
function Example({ curl, py, js }: { curl: string; py: string; js: string }) {
  const [lang, setLang] = useState("curl");
  return (
    <div className="flex flex-col gap-2">
      <Tabs variant="underline" value={lang} onValueChange={(v) => setLang(String(v))}
        tabs={[{ value: "curl", label: "curl" }, { value: "py", label: "Python" }, { value: "js", label: "JavaScript" }]} />
      <Code code={lang === "curl" ? curl : lang === "py" ? py : js} />
    </div>
  );
}

function Section({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <LayerCard id={id}>
      <LayerCard.Secondary>{title}</LayerCard.Secondary>
      <LayerCard.Primary className="flex flex-col gap-4 text-sm leading-relaxed">{children}</LayerCard.Primary>
    </LayerCard>
  );
}

const P = ({ children }: { children: ReactNode }) => <p className="text-kumo-default">{children}</p>;
const H = ({ children }: { children: ReactNode }) => <h3 className="mt-2 text-sm font-semibold text-kumo-default">{children}</h3>;

type Row = [method: string, path: string, who: "leitor" | "analista", desc: string];
function Endpoints({ rows }: { rows: Row[] }) {
  return (
    <div className="overflow-x-auto rounded-md border border-kumo-hairline">
      <Table>
        <Table.Header><Table.Row>
          <Table.Head>Método</Table.Head><Table.Head>Caminho</Table.Head><Table.Head>Quem</Table.Head><Table.Head>O que faz</Table.Head>
        </Table.Row></Table.Header>
        <Table.Body>
          {rows.map(([m, p, w, d]) => (
            <Table.Row key={m + p}>
              <Table.Cell><Badge variant={m === "GET" ? "neutral" : m === "DELETE" ? "red" : "blue"}>{m}</Badge></Table.Cell>
              <Table.Cell><Mono>{p}</Mono></Table.Cell>
              <Table.Cell><Text size="sm">{w}</Text></Table.Cell>
              <Table.Cell><Text size="sm">{d}</Text></Table.Cell>
            </Table.Row>
          ))}
        </Table.Body>
      </Table>
    </div>
  );
}

const SECTIONS = [
  ["inicio", "Visão geral"], ["auth", "Autenticação"], ["formato", "Formato e erros"], ["leitura", "Leitura"],
  ["incidentes", "Incidentes"], ["escrita", "Alterações na Cloudflare"], ["receitas", "Receitas"], ["cf", "Token da Cloudflare"],
] as const;

export function ApiDocs() {
  const ZONE = "0123456789abcdef0123456789abcdef";
  return (
    <div className="flex max-w-4xl flex-col gap-4">
      <div>
        <h1 className="text-xl font-semibold">API do painel</h1>
        <Text variant="secondary">Tudo que a tela faz também pode ser feito por código. Esta página mostra como, com exemplos prontos para copiar.</Text>
      </div>
      <div className="flex flex-wrap gap-2">
        {SECTIONS.map(([id, label]) => (
          <a key={id} href={`#${id}`} onClick={(e) => { e.preventDefault(); document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" }); }}
            className="rounded-full border border-kumo-hairline px-3 py-1 text-xs text-kumo-default hover:bg-kumo-recessed">{label}</a>
        ))}
      </div>

      <Section id="inicio" title="Visão geral">
        <P>A API é a mesma que a tela usa. Ela responde JSON em <Mono>{BASE}/api/…</Mono> e lê dados já coletados no D1, então consultar não gasta cota da Cloudflare. Só as chamadas de alteração falam com a API da Cloudflare.</P>
        <ul className="list-disc pl-5 text-kumo-default">
          <li><b>Leitor</b> consulta. <b>Analista</b> também sincroniza, triagem de incidentes e altera a Cloudflare.</li>
          <li>Cada usuário só vê as zonas liberadas para ele (<Mono>ZONE_ACL</Mono>).</li>
          <li>Alterações exigem <Mono>ALLOW_WRITE="true"</Mono> no Worker e ficam na auditoria com quem, quando, antes e depois.</li>
        </ul>
        <Banner variant="alert" icon={<InfoIcon weight="fill" />} title="Não existe chave de API própria do painel"
          description="O acesso por código usa um service token do Cloudflare Access, descrito abaixo. Quem tiver o token acessa o painel com o papel que você der a ele, então guarde-o como segredo." />
      </Section>

      <Section id="auth" title="Autenticação">
        <P>O painel fica atrás do Cloudflare Access. Para um script entrar, crie um <b>service token</b> e autorize-o na aplicação do painel.</P>
        <ol className="list-decimal space-y-1 pl-5 text-kumo-default">
          <li>Zero Trust → Access → <b>Service credentials</b> → Create service token. Copie o <Mono>Client ID</Mono> e o <Mono>Client Secret</Mono> (o secret só aparece uma vez) e defina uma validade.</li>
          <li>Na aplicação do painel, crie uma política com a ação <b>Service Auth</b> incluindo esse token. Uma política "Allow" comum <b>não</b> deixa um service token passar.</li>
          <li>Envie os dois cabeçalhos <Mono>CF-Access-Client-Id</Mono> e <Mono>CF-Access-Client-Secret</Mono> em toda chamada.</li>
          <li>Confira quem o painel enxerga: <Mono>GET /api/me</Mono>. O service token aparece com o Client ID como identidade.</li>
          <li>Se <Mono>ANALYSTS</Mono> estiver preenchido, acrescente essa identidade na lista (Configurações do painel → Acesso), senão o token será só leitor. Se <Mono>ANALYSTS</Mono> estiver vazio, todo acesso aprovado já é analista.</li>
        </ol>
        <Example
          curl={`export PAINEL="${BASE}"
export CF_ID="xxxxxxxx.access"        # Client ID do service token
export CF_SECRET="xxxxxxxxxxxxxxxx"   # Client Secret

curl -s "$PAINEL/api/me" \\
  -H "CF-Access-Client-Id: $CF_ID" \\
  -H "CF-Access-Client-Secret: $CF_SECRET"
# {"email":"xxxxxxxx.access","role":"analyst","scope":"all"}`}
          py={`import os, requests

PAINEL = "${BASE}"
s = requests.Session()
s.headers.update({
    "CF-Access-Client-Id": os.environ["CF_ID"],
    "CF-Access-Client-Secret": os.environ["CF_SECRET"],
    "X-Requested-With": "panel",   # obrigatório em POST/PATCH/PUT/DELETE
})

print(s.get(f"{PAINEL}/api/me", timeout=30).json())`}
          js={`// Node 18+ (fetch nativo). Segredos em variáveis de ambiente, nunca no código.
const PAINEL = "${BASE}";
const headers = {
  "CF-Access-Client-Id": process.env.CF_ID,
  "CF-Access-Client-Secret": process.env.CF_SECRET,
  "X-Requested-With": "panel", // obrigatório em POST/PATCH/PUT/DELETE
};

const me = await (await fetch(\`\${PAINEL}/api/me\`, { headers })).json();
console.log(me);`}
        />
        <H>Regras que valem para todas as chamadas</H>
        <ul className="list-disc pl-5 text-kumo-default">
          <li>Em qualquer método diferente de GET, envie <Mono>X-Requested-With: panel</Mono>. Sem ele, o painel responde 403 "CSRF".</li>
          <li>Em POST, PATCH e PUT, envie <Mono>Content-Type: application/json</Mono>. Corpo máximo de 25 KB.</li>
          <li>Resposta HTML de login (em vez de JSON) quer dizer que o Access recusou: confira o token e a política Service Auth.</li>
        </ul>
      </Section>

      <Section id="formato" title="Formato e erros">
        <P>Sucesso devolve JSON. Em alteração, o formato é <Mono>{`{ "ok": true, "message": "…" }`}</Mono>. Erro devolve <Mono>{`{ "error": "mensagem" }`}</Mono> com o status HTTP certo.</P>
        <div className="overflow-x-auto rounded-md border border-kumo-hairline">
          <Table>
            <Table.Header><Table.Row><Table.Head>Status</Table.Head><Table.Head>Significado</Table.Head><Table.Head>O que fazer</Table.Head></Table.Row></Table.Header>
            <Table.Body>
              {[
                ["400", "Validação recusou (valor fora da lista, IP inválido, regra ampla demais) ou a Cloudflare recusou por falta de permissão do token", "Leia o campo error e corrija o corpo"],
                ["403", "Sem papel de analista, edição desligada (ALLOW_WRITE) ou faltou X-Requested-With", "Confira /api/me e o cabeçalho"],
                ["404", "Zona, regra ou rota inexistente, ou fora do seu escopo", "Pegue o id certo em /api/zones"],
                ["413", "Corpo grande demais", "Reduza o JSON"],
                ["429", "Limite de 30 alterações por hora, ou sincronização manual repetida (1 a cada 5 min)", "Espere e tente de novo"],
                ["5xx", "Erro interno ou da Cloudflare. A mensagem traz só uma referência (ray id)", "Tente depois; informe a referência ao administrador"],
              ].map(([s, a, b]) => (
                <Table.Row key={s}><Table.Cell><Mono>{s}</Mono></Table.Cell><Table.Cell><Text size="sm">{a}</Text></Table.Cell><Table.Cell><Text size="sm">{b}</Text></Table.Cell></Table.Row>
              ))}
            </Table.Body>
          </Table>
        </div>
        <P>Datas são ISO 8601 em UTC. O parâmetro <Mono>hours</Mono> vai de 1 a 8760 (1 ano). Os dados ficam retidos por <Mono>RETENTION_DAYS</Mono> (90 por padrão), então períodos maiores voltam vazios.</P>
      </Section>

      <Section id="leitura" title="Leitura">
        <P>O <Mono>:id</Mono> da zona é o valor de 32 caracteres que <Mono>GET /api/zones</Mono> devolve no campo <Mono>id</Mono>.</P>
        <Endpoints rows={[
          ["GET", "/api/me", "leitor", "Quem você é, papel e escopo de zonas"],
          ["GET", "/api/zones", "leitor", "Zonas visíveis, com eventos das últimas 24 h e estado da coleta"],
          ["GET", "/api/usage", "leitor", "Consumo do orçamento do D1 e da API"],
          ["GET", "/api/health", "analista", "Saúde da ingestão"],
          ["GET", "/api/ip/:ip?hours=", "leitor", "Tudo que o painel sabe sobre um IP"],
          ["GET", "/api/zones/:id/summary?hours=", "leitor", "Totais, séries por hora e top origens"],
          ["GET", "/api/zones/:id/timeline?hours=&ip=&asn=&action=&limit=", "leitor", "Linha do tempo de eventos (cronológica) com histograma, filtrável por IP, ASN e ação"],
          ["GET", "/api/zones/:id/graph?hours=&ip=&asn=&ips=&min=", "leitor", "Grafo ASN → IP → evento → caminho (nós e arestas com volume)"],
          ["GET", "/api/zones/:id/geo?hours=&country=", "leitor", "Mapa-múndi: métricas por país e por ASN; com country, detalhe do país"],
          ["GET", "/api/zones/:id/posture", "leitor", "Checklist de postura com nota (TLS, WAF, DNS, e-mail, origem)"],
          ["GET", "/api/zones/:id/exposure", "leitor", "Achados de exposição (IP de origem, CNAME órfão) e nomes vistos em Certificate Transparency"],
          ["POST", "/api/zones/:id/exposure", "analista", "Roda a varredura agora (mínimo 5 min entre varreduras)"],
          ["GET", "/api/zones/:id/changes?days=", "leitor", "Mudanças de configuração detectadas entre sincronizações (inclui as feitas fora do painel)"],
          ["GET", "/api/zones/:id/noc", "leitor", "Série por hora (26h), pico de tráfego e 5xx"],
          ["GET", "/api/zones/:id/auth-abuse?hours=", "leitor", "Abuso em endpoints de login: credential stuffing e força bruta"],
          ["GET", "/api/cf-audit?days=", "analista", "Log de auditoria da conta Cloudflare (exige acesso a todas as zonas e Account Settings: Read)"],
          ["GET", "/api/zones/:id/events", "leitor", "Eventos paginados (filtros abaixo)"],
          ["GET", "/api/zones/:id/events.csv", "leitor", "Os mesmos eventos em CSV"],
          ["GET", "/api/zones/:id/actions?hours=", "leitor", "Ações por produto e regras mais acionadas"],
          ["GET", "/api/zones/:id/hunting?hours=", "leitor", "Resultados de hunting"],
          ["GET", "/api/zones/:id/explore?q=&hours=&by=", "leitor", "Explorador de eventos (consulta KQL-like, parametrizada)"],
          ["POST", "/api/zones/:id/explore/saved", "analista", "Salva uma consulta do explorador"],
          ["GET", "/api/zones/:id/traffic?hours=", "leitor", "Tráfego, cache e origem"],
          ["GET", "/api/zones/:id/advanced?hours=", "leitor", "Recursos avançados (bots, API, rate limit)"],
          ["GET", "/api/zones/:id/sankey?kind=origin&hours=", "leitor", "Dados do fluxo origem → alvo → desfecho"],
          ["GET", "/api/zones/:id/rules", "leitor", "Rulesets, regras com hits em 7 dias e IP Access Rules"],
          ["GET", "/api/zones/:id/dns", "leitor", "Registros DNS"],
          ["GET", "/api/zones/:id/settings", "leitor", "Configurações da zona"],
        ]} />
        <H>Filtros de /events</H>
        <P>
          <Mono>hours</Mono> (ou <Mono>from</Mono> e <Mono>to</Mono> em ISO), <Mono>action</Mono>, <Mono>source</Mono>, <Mono>ip</Mono>, <Mono>country</Mono>, <Mono>asn</Mono>,
          {" "}<Mono>host</Mono>, <Mono>rule</Mono>, <Mono>method</Mono>, <Mono>limit</Mono> (até 500) e <Mono>offset</Mono>. A resposta é <Mono>{`{ "total": 123, "rows": [ … ] }`}</Mono>.
        </P>
        <Example
          curl={`# Zonas
curl -s "$PAINEL/api/zones" -H "CF-Access-Client-Id: $CF_ID" -H "CF-Access-Client-Secret: $CF_SECRET"

# Bloqueios vindos da China nas últimas 6 h
curl -s "$PAINEL/api/zones/${ZONE}/events?hours=6&action=block&country=CN&limit=50" \\
  -H "CF-Access-Client-Id: $CF_ID" -H "CF-Access-Client-Secret: $CF_SECRET"`}
          py={`zonas = s.get(f"{PAINEL}/api/zones", timeout=30).json()
zona = next(z for z in zonas if z["name"] == "exemplo.com")

r = s.get(f"{PAINEL}/api/zones/{zona['id']}/events",
          params={"hours": 6, "action": "block", "country": "CN", "limit": 50}, timeout=30)
dados = r.json()
print(dados["total"], "eventos")
for e in dados["rows"]:
    print(e["datetime"], e["client_ip"], e["action"], e["rule_description"])`}
          js={`const zonas = await (await fetch(\`\${PAINEL}/api/zones\`, { headers })).json();
const zona = zonas.find((z) => z.name === "exemplo.com");

const q = new URLSearchParams({ hours: 6, action: "block", country: "CN", limit: 50 });
const { total, rows } = await (await fetch(\`\${PAINEL}/api/zones/\${zona.id}/events?\${q}\`, { headers })).json();
console.log(total, "eventos");
for (const e of rows) console.log(e.datetime, e.client_ip, e.action, e.rule_description);`}
        />
        <P>Para paginar, aumente <Mono>offset</Mono> de <Mono>limit</Mono> em <Mono>limit</Mono> até juntar <Mono>total</Mono> linhas. Respostas de relatório ficam em cache por alguns minutos.</P>
      </Section>

      <Section id="incidentes" title="Incidentes">
        <Endpoints rows={[
          ["GET", "/api/incidents?status=open&severity=&kind=&zone=&days=", "leitor", "Lista. status: open (não resolvidos), new, active, resolved"],
          ["GET", "/api/incidents/:id", "leitor", "Detalhe, evidências e histórico"],
          ["PATCH", "/api/incidents/:id", "analista", "Corpo: status (new, active, resolved), classification (true_positive, false_positive, informational ou vazio), assigned_to"],
          ["POST", "/api/incidents/:id/verdict", "analista", "Corpo: entity_type (ip, uri, ua), value, verdict (malicious, suspicious, clean ou vazio)"],
          ["POST", "/api/incidents/correlate", "analista", "Roda a correlação agora (exige acesso a todas as zonas)"],
        ]} />
        <Example
          curl={`# Assumir um incidente e marcar como ativo
curl -s -X PATCH "$PAINEL/api/incidents/42" \\
  -H "CF-Access-Client-Id: $CF_ID" -H "CF-Access-Client-Secret: $CF_SECRET" \\
  -H "X-Requested-With: panel" -H "Content-Type: application/json" \\
  -d '{"status":"active","assigned_to":"ana@exemplo.com"}'`}
          py={`abertos = s.get(f"{PAINEL}/api/incidents", params={"status": "open", "severity": "high"}, timeout=30).json()
for i in abertos:
    print(i["id"], i["zone_name"], i["severity"], i["status"])

s.patch(f"{PAINEL}/api/incidents/{abertos[0]['id']}",
        json={"status": "active", "assigned_to": "ana@exemplo.com"}, timeout=30)`}
          js={`const post = (path, method, body) => fetch(\`\${PAINEL}\${path}\`, {
  method, headers: { ...headers, "Content-Type": "application/json" }, body: JSON.stringify(body),
}).then(async (r) => { const j = await r.json(); if (!r.ok) throw new Error(j.error); return j; });

await post("/api/incidents/42", "PATCH", { status: "active", assigned_to: "ana@exemplo.com" });`}
        />
      </Section>

      <Section id="escrita" title="Alterações na Cloudflare">
        <P>Todas passam pelo caminho <Mono>/api/zones/:id/write/…</Mono>, exigem papel de analista e <Mono>ALLOW_WRITE="true"</Mono>, valem no máximo 30 por hora por usuário e geram registro de auditoria. Os valores aceitos vêm de listas fechadas: use <Mono>GET /api/write/catalog</Mono> para ver as listas e o estado da edição.</P>
        <Endpoints rows={[
          ["POST", "/write/ip-rules", "analista", "Cria IP Access Rule. Corpo: mode, target, value, notes, expires_hours (1 a 2160), incident_id"],
          ["DELETE", "/write/ip-rules/:ruleId", "analista", "Remove IP Access Rule da zona"],
          ["POST", "/write/waf-rules", "analista", "Cria regra personalizada do WAF por campos (veja abaixo)"],
          ["PATCH", "/write/waf-rules/:ruleId", "analista", "Corpo: enabled e/ou action"],
          ["DELETE", "/write/waf-rules/:ruleId", "analista", "Remove regra personalizada do WAF"],
          ["PATCH", "/write/settings/:settingId", "analista", "Corpo: value (veja o catálogo). HSTS usa objeto"],
          ["PATCH", "/write/dns/:recordId", "analista", "Corpo: proxied, content, ttl, comment (A, AAAA, CNAME, TXT)"],
        ]} />
        <Text variant="secondary" size="xs">Os caminhos acima começam em <Mono>/api/zones/:id</Mono>.</Text>
        <H>IP Access Rule</H>
        <P><Mono>mode</Mono>: block, managed_challenge, js_challenge, challenge ou whitelist. <Mono>target</Mono>: ip, ip_range (/16 e /24 em IPv4; /32, /48 e /64 em IPv6), asn (AS64500) ou country (CN, ou T1 para Tor). Com <Mono>expires_hours</Mono>, o painel remove a regra sozinho no prazo. IPs da allowlist do hunting não podem ser bloqueados.</P>
        <Example
          curl={`curl -s -X POST "$PAINEL/api/zones/${ZONE}/write/ip-rules" \\
  -H "CF-Access-Client-Id: $CF_ID" -H "CF-Access-Client-Secret: $CF_SECRET" \\
  -H "X-Requested-With: panel" -H "Content-Type: application/json" \\
  -d '{"mode":"block","target":"ip","value":"203.0.113.10","expires_hours":24,"notes":"scan SSH, ticket 123"}'`}
          py={`r = s.post(f"{PAINEL}/api/zones/{ZONA}/write/ip-rules", timeout=60, json={
    "mode": "block", "target": "ip", "value": "203.0.113.10",
    "expires_hours": 24, "notes": "scan SSH, ticket 123",
})
print(r.status_code, r.json())`}
          js={`await post(\`/api/zones/\${ZONA}/write/ip-rules\`, "POST", {
  mode: "block", target: "ip", value: "203.0.113.10", expires_hours: 24, notes: "scan SSH, ticket 123",
});`}
        />
        <H>Regra personalizada do WAF</H>
        <P>
          Você não escreve a expressão da Cloudflare: informa condições e o servidor monta a expressão. Condições se unem com <b>E</b>; valores dentro de uma condição se unem com <b>OU</b>.
          Campos e operadores: <Mono>country</Mono>, <Mono>asn</Mono> e <Mono>ip</Mono> (in, not_in); <Mono>path</Mono> (eq, starts_with, contains); <Mono>method</Mono> e <Mono>host</Mono> (in).
          Ações: block, managed_challenge, js_challenge e challenge. <Mono>position</Mono>: "first" ou "last" (padrão).
        </P>
        <Example
          curl={`# Desafio em /admin e /wp-login.php para quem não está no Brasil
curl -s -X POST "$PAINEL/api/zones/${ZONE}/write/waf-rules" \\
  -H "CF-Access-Client-Id: $CF_ID" -H "CF-Access-Client-Secret: $CF_SECRET" \\
  -H "X-Requested-With: panel" -H "Content-Type: application/json" \\
  -d '{
    "action": "managed_challenge",
    "description": "admin fora do Brasil",
    "position": "first",
    "conditions": [
      {"field": "path",    "op": "starts_with", "values": ["/admin", "/wp-login.php"]},
      {"field": "country", "op": "not_in",      "values": ["BR"]}
    ]
  }'`}
          py={`regra = {
    "action": "managed_challenge",
    "description": "admin fora do Brasil",
    "position": "first",
    "conditions": [
        {"field": "path",    "op": "starts_with", "values": ["/admin", "/wp-login.php"]},
        {"field": "country", "op": "not_in",      "values": ["BR"]},
    ],
}
r = s.post(f"{PAINEL}/api/zones/{ZONA}/write/waf-rules", json=regra, timeout=60)
r.raise_for_status()`}
          js={`await post(\`/api/zones/\${ZONA}/write/waf-rules\`, "POST", {
  action: "managed_challenge",
  description: "admin fora do Brasil",
  position: "first",
  conditions: [
    { field: "path", op: "starts_with", values: ["/admin", "/wp-login.php"] },
    { field: "country", op: "not_in", values: ["BR"] },
  ],
});`}
        />
        <P>O servidor recusa com 400 regras amplas demais (só método HTTP, ou só "não está em" com bloquear), <Mono>starts_with "/"</Mono>, IP da allowlist, faixa maior que /8 em IPv4 ou /16 em IPv6, e caracteres de expressão nos caminhos. A descrição ganha o prefixo <Mono>[painel]</Mono>. A zona Free tem poucas regras personalizadas: se acabar o limite, a Cloudflare recusa e o erro vem em <Mono>error</Mono>.</P>
        <H>Configuração da zona e DNS</H>
        <Example
          curl={`# Ligar Under Attack
curl -s -X PATCH "$PAINEL/api/zones/${ZONE}/write/settings/security_level" \\
  -H "CF-Access-Client-Id: $CF_ID" -H "CF-Access-Client-Secret: $CF_SECRET" \\
  -H "X-Requested-With: panel" -H "Content-Type: application/json" \\
  -d '{"value":"under_attack"}'

# Ligar o proxy de um registro DNS
curl -s -X PATCH "$PAINEL/api/zones/${ZONE}/write/dns/<id-do-registro>" \\
  -H "CF-Access-Client-Id: $CF_ID" -H "CF-Access-Client-Secret: $CF_SECRET" \\
  -H "X-Requested-With: panel" -H "Content-Type: application/json" \\
  -d '{"proxied":true}'`}
          py={`s.patch(f"{PAINEL}/api/zones/{ZONA}/write/settings/security_level", json={"value": "under_attack"}, timeout=60)

registros = s.get(f"{PAINEL}/api/zones/{ZONA}/dns", timeout=30).json()
www = next(r for r in registros if r["name"] == "www.exemplo.com" and r["type"] == "CNAME")
s.patch(f"{PAINEL}/api/zones/{ZONA}/write/dns/{www['id']}", json={"proxied": True}, timeout=60)`}
          js={`await post(\`/api/zones/\${ZONA}/write/settings/security_level\`, "PATCH", { value: "under_attack" });

const registros = await (await fetch(\`\${PAINEL}/api/zones/\${ZONA}/dns\`, { headers })).json();
const www = registros.find((r) => r.name === "www.exemplo.com" && r.type === "CNAME");
await post(\`/api/zones/\${ZONA}/write/dns/\${www.id}\`, "PATCH", { proxied: true });`}
        />
        <H>Configurações e auditoria do painel</H>
        <Endpoints rows={[
          ["GET", "/api/config", "analista", "Valores editáveis e de onde cada um vem"],
          ["PUT", "/api/config/:chave", "analista", "Corpo: value. Chaves: HUNT_ALLOWLIST, INCIDENT_MIN_EVENTS, RETENTION_DAYS, ANALYSTS, ZONE_ACL"],
          ["DELETE", "/api/config/:chave", "analista", "Volta ao valor do wrangler.toml"],
          ["GET", "/api/audit?days=30", "analista", "Auditoria das alterações (até 300 linhas)"],
          ["GET", "/api/alerts", "analista", "Canais de alerta (URLs mascaradas), tipos ativos e últimos envios"],
          ["PUT", "/api/alerts", "analista", "Corpo parcial: email_to, email_from, teams_url, slack_url (vazio remove), events, min_severity, panel_url. Exige acesso a todas as zonas"],
          ["POST", "/api/alerts/test", "analista", "Corpo: channel (email, teams, slack ou all). Até 5 testes por hora"],
          ["GET", "/api/token", "analista", "Tipo, status e validade dos tokens da Cloudflare em uso"],
          ["POST", "/api/sync e /api/zones/:id/sync", "analista", "Coleta agora. Uma vez a cada 5 minutos por usuário"],
        ]} />
      </Section>

      <Section id="receitas" title="Receitas">
        <H>Bloquear IPs de uma lista por 24 h</H>
        <Code code={`import csv, os, requests

PAINEL, ZONA = "${BASE}", "${ZONE}"
s = requests.Session()
s.headers.update({"CF-Access-Client-Id": os.environ["CF_ID"], "CF-Access-Client-Secret": os.environ["CF_SECRET"],
                  "X-Requested-With": "panel"})

with open("ips.csv") as f:
    for ip, motivo in csv.reader(f):
        r = s.post(f"{PAINEL}/api/zones/{ZONA}/write/ip-rules", timeout=60, json={
            "mode": "block", "target": "ip", "value": ip, "expires_hours": 24, "notes": motivo})
        print(ip, r.status_code, r.json().get("message") or r.json().get("error"))
        if r.status_code == 429:      # limite de 30 por hora
            break`} />
        <P>Para listas grandes, prefira um bloqueio por faixa, ASN ou regra do WAF com vários valores: o limite é de 30 alterações por hora por usuário.</P>
        <H>Exportar os eventos de ontem para análise</H>
        <Code code={`curl -s "$PAINEL/api/zones/${ZONE}/events.csv?hours=24&action=block" \\
  -H "CF-Access-Client-Id: $CF_ID" -H "CF-Access-Client-Secret: $CF_SECRET" -o bloqueios.csv`} />
        <H>Alertar quando houver incidente novo de severidade alta</H>
        <Code code={`import os, requests
s = requests.Session()
s.headers.update({"CF-Access-Client-Id": os.environ["CF_ID"], "CF-Access-Client-Secret": os.environ["CF_SECRET"]})
novos = s.get("${BASE}/api/incidents", params={"status": "new", "severity": "high", "days": 1}, timeout=30).json()
if novos:
    print(f"{len(novos)} incidente(s) novo(s) de severidade alta")   # troque por Teams, e-mail, ticket…`} />
        <Text variant="secondary" size="xs">Rode em cron, GitHub Actions ou na automação do seu SOC. Use um service token só de leitura para consultas.</Text>
      </Section>

      <Section id="cf" title="Token da Cloudflare (quem fala com a Cloudflare)">
        <P>O Worker usa o secret <Mono>CF_API_TOKEN</Mono> (leitura) e, se existir, <Mono>CF_API_TOKEN_WRITE</Mono> (alterações). Os dois podem ser token de pessoa ou de conta. O painel mostra o tipo e a validade em Configurações do painel → Edição na Cloudflare.</P>
        <div className="overflow-x-auto rounded-md border border-kumo-hairline">
          <Table>
            <Table.Header><Table.Row><Table.Head>Recurso</Table.Head><Table.Head>Permissão da zona</Table.Head></Table.Row></Table.Header>
            <Table.Body>
              {[
                ["Listar zonas, DNS e configurações (leitura)", "Zone: Read, DNS: Read, Zone Settings: Read"],
                ["Eventos e analytics", "Analytics: Read"],
                ["Ver regras do WAF e rulesets", "Zone WAF: Read"],
                ["Criar, editar e remover regras do WAF", "Zone WAF: Edit"],
                ["IP Access Rules", "Firewall Services: Edit"],
                ["Alterar configurações da zona", "Zone Settings: Edit"],
                ["Editar DNS", "DNS: Edit"],
              ].map(([a, b]) => <Table.Row key={a}><Table.Cell><Text size="sm">{a}</Text></Table.Cell><Table.Cell><Text size="sm">{b}</Text></Table.Cell></Table.Row>)}
            </Table.Body>
          </Table>
        </div>
        <P>Restrinja o token às zonas que o painel gerencia e dê uma data de validade. Para trocar, grave o novo valor com <Mono>wrangler secret put CF_API_TOKEN</Mono> (ou <Mono>CF_API_TOKEN_WRITE</Mono>); não precisa de novo deploy. Se preferir chamar a API da Cloudflare direto, sem o painel, use os mesmos tokens em <Mono>https://api.cloudflare.com/client/v4</Mono> com <Mono>Authorization: Bearer …</Mono>. Nesse caso, a auditoria e os limites do painel não se aplicam.</P>
      </Section>
    </div>
  );
}
