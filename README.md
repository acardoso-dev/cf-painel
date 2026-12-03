# Painel Cloudflare — DNS, Regras e Eventos WAF por domínio

> 🇬🇧 English: [README.en.md](README.en.md) · A interface é **multi-idioma: português (padrão) e inglês** — veja [Idiomas](#idiomas).

Painel em **Cloudflare Workers + D1**, protegido por **Cloudflare Access**. Ele lê, pela API, os dados de zonas que ficam em **outra conta** (a dos administradores) e mostra tudo separado por domínio:

- **Visão geral**: eventos de segurança por hora ou dia, ação, serviço, top IPs, regras, países, ASNs, paths e hosts. Clicar em qualquer item filtra os eventos.
- **Navegação**: sidebar fixa com os módulos agrupados (Monitoramento, Investigação, Proteção e infraestrutura).
- **Linha do tempo**, **Grafo de ataque** (ASN → IP → evento → caminho, em tela cheia) e **Mapa-múndi**: veja [docs/navegacao-timeline-grafo-mapa.md](docs/navegacao-timeline-grafo-mapa.md).
- **Eventos WAF**: busca, filtros, detalhe de cada evento (Ray ID, regra, IP, ASN, UA…) e exportação em CSV.
- **Regras**: custom rules, exceções e execução de managed rules, rate limiting e demais rulesets da zona, com *hits nos últimos 7 dias*; também IP Access Rules.
- **DNS**: registros com destaque para o que é *proxied* (passa pelo WAF) e o que é *DNS only* (exposto direto).
- **Configurações**: SSL/TLS, TLS mínimo, HSTS, security level etc.
- **Relatórios em PDF** (semanal e mensal): Resumo Executivo e Assuntos Técnicos, sob demanda ou agendados por e-mail, com a logo e a fonte (Google Fonts) escolhidas no painel e, opcionalmente, guardados em um bucket **R2 privado**. Veja [Relatórios semanal e mensal (PDF)](#relatórios-semanal-e-mensal-pdf).

```
 Conta dos admins (zonas)            Sua conta
 ┌──────────────────────┐   API    ┌──────────────────────────────────────┐
 │ api.cloudflare.com   │◀─────────│ Worker (cron 10 min / 1 h)           │
 │  REST + GraphQL      │  token   │   ├─ grava no D1                      │
 └──────────────────────┘ read-only│   └─ serve o painel + /api/*          │
                                   │ Cloudflare Access na frente + JWT    │
                                   └──────────────────────────────────────┘
```

## Idiomas

O painel é **multi-idioma: português (padrão) e inglês**, por escolha de cada usuário.

- **Troca**: botão **PT / EN** no rodapé do menu lateral. A escolha fica no navegador (`localStorage`, chave `panel.lang`) e a página recarrega no novo idioma. O padrão é português.
- **O que é traduzido**: toda a interface, datas e números (`pt-BR` / `en-US`), nomes de países (via `Intl`) e os textos gerados pelo servidor (erros, achados de postura, descrições das técnicas MITRE, consultas prontas do explorador, rótulos das configurações). A interface envia o cabeçalho `X-Lang` (`pt` ou `en`) e o Worker responde nesse idioma; o cache de respostas é separado por idioma.
- **Alertas e tarefas agendadas**: no cron não há usuário, então seguem uma configuração do painel: **Configurações do painel → Alertas → Idioma dos alertas**. Vale para Slack/Teams/e-mail e para os textos gerados pelo cron (títulos de incidente, notas de coleta).
- **API**: `X-Lang: en` em qualquer chamada devolve mensagens e catálogos em inglês. Valores de dados (severidade `Crítica/Alta/Média/Baixa`, status, nomes de campo) **não** são traduzidos, então scripts funcionam nos dois idiomas.
- **Novo texto**: o texto em português é a chave do dicionário. Use `tr("Texto em português")` (interface: `web/src/i18n.ts`; servidor: `src/i18n.ts`) e acrescente a tradução em `shared/en.ts`. Valores entram como `{0}`, `{1}`: `tr("{0} eventos", [n])`. Texto sem tradução cai para o português, então nada some da tela.

## Telas

Capturas com dados fictícios (domínio `exemplo.com.br`). Os módulos ficam na sidebar, em três grupos.

### Monitoramento

**Busca global**: a caixa no topo da barra lateral procura IP, ASN, caminho, host, regra, Ray ID, user-agent e país em todos os domínios (Enter). O resultado mostra em quais domínios o termo apareceu, os eventos mais recentes e os incidentes relacionados; clicar abre o domínio já filtrado.

![Busca global](docs/img/busca-global.png)

![Busca global: destino](docs/img/busca-global-destino.png)

**Novidades em protótipo** (detalhes e planos em [docs/roadmap-evolucao.md](docs/roadmap-evolucao.md)):

- **Bloqueio em lote** dos IPs de um incidente, com prévia, validade e auditoria.
- **Reputação** dos IPs (Tor, nuvem, VPN) na tabela do incidente e na investigação.
- **Linha de base**: aviso quando o volume das últimas 3 horas passa muito do normal das mesmas horas nos 14 dias anteriores.
- **Alerta de SLA**: incidente grave sem responsável além da meta.
- **Comparativo com o período anterior** no resumo executivo e atraso da coleta por domínio em Saúde da ingestão.
- **Testes**: `npm test`.

![Bloqueio em lote](docs/img/bloqueio-em-lote.png)

![Linha de base](docs/img/linha-de-base.png)

![Resumo executivo com comparativo](docs/img/resumo-comparativo.png)



**Filtros nas tabelas**: as tabelas ganham chips no estilo do Sentinel ("Campo: Qualquer ✕"), com seleção múltipla de valores, busca na lista e "Adicionar filtro". Em Eventos WAF o filtro é aplicado no servidor (ação, serviço, país, host e método); nas demais tabelas, nas colunas com poucos valores repetidos.


**Visão geral**: Eventos por período, ação, serviço, top IPs, regras, países, ASNs e fluxo origem → alvo → desfecho. Clicar em um item filtra os eventos.

![Visão geral](docs/img/visao-geral.png)

**Incidentes**: Fila de incidentes correlacionados por IP, com severidade, status e classificação.

![Incidentes](docs/img/incidentes.png)

**Incidentes: Kanban**: Quadro Novo / Em andamento / Resolvido; arraste o cartão para mudar o status.

![Incidentes: Kanban](docs/img/kanban.png)

**Detalhe do incidente**: História do ataque, MITRE ATT&CK, alertas, ativos, evidências e semelhantes.

![Detalhe do incidente](docs/img/incidente-detalhe.png)

**Eventos WAF**: Busca, filtros, detalhe de cada evento e exportação em CSV.

![Eventos WAF](docs/img/eventos.png)

**Linha do tempo**: Cronologia dos eventos com histograma, filtrável por IP, ASN e ação.

![Linha do tempo](docs/img/timeline.png)

**Mapa-múndi**: Origem do tráfego e das ameaças por país, com métrica selecionável.

![Mapa-múndi](docs/img/mapa.png)

**Grafo de ataque**: ASN → IP → evento (ação e regra) → host e caminho, em largura total. Começa recolhido (só as origens): clique em um nó para expandir seus filhos; "Expandir tudo" e "Recolher tudo" ficam na barra.

![Grafo de ataque](docs/img/grafo.png)

**Relatórios**: Relatórios semanal e mensal em PDF, com geração manual, histórico e envio por e-mail.

![Relatórios](docs/img/relatorios.png)

**SOC e detecção**: Regras de detecção, alertas e o que cada uma encontrou nos eventos coletados.

![SOC e detecção](docs/img/soc.png)

### Investigação

**Ações e regras**: O que cada serviço e regra do WAF fez, com ações, passagens e hits.

![Ações e regras](docs/img/acoes.png)

**Hunting**: Técnicas MITRE, rajadas, tentativas de login, caminhos sensíveis e ferramentas de scan.

![Hunting](docs/img/hunting.png)

**Explorador de eventos**: Consultas no estilo KQL, resumo por campo, histograma, consultas salvas e exportação em CSV.

![Explorador de eventos](docs/img/explorador.png)

**Investigação de IP**: Perfil do IP em todos os domínios, com ASN, regras, caminhos, técnicas e atalho para bloquear.

![Investigação de IP](docs/img/investigacao-ip.png)

**Recursos avançados**: Attack Score, bots, JA3/JA4 e credenciais vazadas, ativados conforme o plano da zona.

![Recursos avançados](docs/img/avancados.png)

### Proteção e infraestrutura

**Origem e desempenho**: Tráfego ao vivo (GraphQL): status por hora, cache, TLS, erros 52x e caminhos lentos.

![Origem e desempenho](docs/img/origem.png)

**Login e NOC**: Credential stuffing, força bruta, pico de tráfego e 5xx. O botão "Criar regra" já abre o criador de regra WAF preenchido.

![Login e NOC](docs/img/noc.png)

**Configuração de regras**: Custom rules, managed e rate limiting, com criação de regra por campos.

![Configuração de regras](docs/img/regras.png)

**DNS**: Registros, com destaque para proxied e DNS only.

![DNS](docs/img/dns.png)

**Configurações da zona**: SSL/TLS, TLS mínimo, HSTS, security level e demais ajustes.

![Configurações da zona](docs/img/configuracoes-zona.png)

**Postura: checklist**: Nota e checklist de TLS, WAF, DNS, SPF/DMARC e origem.

![Postura: checklist](docs/img/postura-checklist.png)

**Postura: exposição**: IP de origem exposto, CNAME órfão e Certificate Transparency.

![Postura: exposição](docs/img/postura-exposicao.png)

**Postura: mudanças**: Mudanças de configuração, com quem alterou (painel ou externo).

![Postura: mudanças](docs/img/postura-mudancas.png)

**Saúde da ingestão**: Coleta por zona, cotas do D1 e modo de ingestão.

![Saúde da ingestão](docs/img/saude.png)

### Configurações do painel

**Hunting e incidentes**: Limiares do motor de hunting e da correlação.

![Hunting e incidentes](docs/img/painel-hunting.png)

**Dados**: Retenção, backfill e limites de uso.

![Dados](docs/img/painel-dados.png)

**Acesso**: Zonas liberadas, papéis e lista de IPs permitidos.

![Acesso](docs/img/painel-acesso.png)

**Alertas**: E-mail, Teams e Slack, com tipos de evento e severidade mínima.

![Alertas](docs/img/alertas.png)

**Edição na Cloudflare**: Estado do token de leitura e de escrita e como ligar a edição.

![Edição na Cloudflare](docs/img/painel-edicao.png)

**Auditoria**: Toda alteração feita pelo painel, com quem fez e o resultado.

![Auditoria](docs/img/painel-auditoria.png)

**Aparência dos relatórios**: Logo, cores e fonte usados no PDF.

![Aparência dos relatórios](docs/img/painel-aparencia.png)

**Atividade dos usuários**: Quem acessou, o que fez e quando, com filtros e exportação em CSV.

![Atividade dos usuários](docs/img/painel-atividade.png)

**Audit Cloudflare**: Log de auditoria da conta Cloudflare (precisa de Account Settings: Read).

![Audit Cloudflare](docs/img/audit-cloudflare.png)

**API (uso por código)**: Documentação dos endpoints com exemplos.

![API (uso por código)](docs/img/api-docs.png)

**Tema claro**: O painel segue o tema claro ou escuro.

![Tema claro](docs/img/tema-claro.png)

![Tema escuro](docs/img/tema-escuro.png)

## Intel e Radar (enriquecimento de IP e ASN)

Na aba Investigação, o card "Intel e Radar da Cloudflare" consulta sob demanda (botão Enriquecer) o tipo de risco, país, organização e usuários estimados do IP e do ASN. Usa a API Intel (por conta) e a API Radar. Cada fonte falha sozinha, sem derrubar a outra, e o resultado fica 24 h em cache no D1.

- Token: leitura em Intel e Radar (Análise e registros).
- Rotas: `GET /api/intel/ip/:ip` e `GET /api/intel/asn/:asn` (`?refresh=1` força nova consulta). Exigem perfil de analista.

## Instalação assistida (um comando)

Para instalar sem decorar os passos, use o assistente. Ele **não faz nada sem a sua confirmação**: cada passo mostra o comando e as alterações (com *diff* do `wrangler.toml`) e espera um "s".

```bash
git clone https://github.com/acardoso-dev/cf-painel.git && cd cf-painel
./scripts/setup.sh              # assistente completo
./scripts/setup.sh --dry-run    # só mostra o que faria, sem executar nem gravar nada
SETUP_LANG=en ./scripts/setup.sh   # em inglês
```

O que ele conduz, em ordem: requisitos (Node 20+) → dependências → login no `wrangler` → dados do **Cloudflare Access** (domínio do time, AUD e hostname) → banco **D1** (cria e grava o `database_id`) → tabelas (`schema.sql`, idempotente) → opcionais: **R2** para os relatórios (bucket privado + binding `REPORTS`) e binding de **e-mail** → **deploy** → secret `CF_API_TOKEN` → verificação de que o hostname pede login do Access.

- **Segurança:** o painel não é publicado sem você confirmar que o hostname está protegido por uma aplicação do Access, e o final testa se o endereço responde sem login (um `200` vira alerta). O token da API é digitado direto no `wrangler secret put`: o script nunca o vê nem o grava.
- **Seguro de repetir:** cada passo detecta o que já está feito e pula (banco criado, R2 ligado etc.). O `wrangler.toml` é copiado para `wrangler.toml.bak-<data>` antes de cada alteração.
- **Antes de rodar:** crie a aplicação do Access (Zero Trust → Access → Applications → Self-hosted) para o hostname e tenha o token de leitura (seção 1). O script lembra disso no passo 4.
- Quem prefere o passo a passo manual segue a seção 2 abaixo; o resultado é o mesmo.

## 1. Token a pedir aos administradores

**My Profile → API Tokens → Create Custom Token**. Todas as permissões são de leitura:

| Tipo | Permissão | Nível |
|---|---|---|
| Zone | Zone | Read |
| Zone | DNS | Read |
| Zone | Analytics | Read |
| Zone | Firewall Services | Read |
| Zone | Zone WAF | Read |
| Zone | Zone Settings | Read |
| Zone | Config Rules / Transform Rules / Dynamic URL Redirects | Read *(opcional, para ver esses rulesets)* |

- **Zone Resources**: *Include → Specific zone* → só os domínios que você deve ver. **É aqui que acontece a segregação.**
- **Client IP filtering**: deixe vazio. O Worker não tem IP de saída fixo.
- **TTL**: defina uma data de expiração (ex.: 90 dias) e combine a rotação.
- Peça que o token seja enviado por um canal seguro (cofre de senhas, não por e-mail ou chat).

Se o token não tiver alguma das permissões, o painel continua funcionando e mostra o erro da parte que faltou no cabeçalho da zona.

## 2. Deploy (na sua conta)

```bash
npm install
npx wrangler login

# Banco D1
npx wrangler d1 create cf-waf-panel        # copie o database_id para o wrangler.toml
npm run db:init                            # cria as tabelas (remoto)

# Token (fica como secret, criptografado)
npx wrangler secret put CF_API_TOKEN

npm run deploy
```

O `schema.sql` é a única definição do banco e é idempotente (`CREATE ... IF NOT EXISTS`), então `npm run db:init` pode ser repetido. O projeto não mantém migrações: se uma versão futura mudar colunas de uma tabela existente, a alteração (`ALTER TABLE`) é aplicada à mão no seu banco e registrada no commit.


## 3. Cloudflare Access (obrigatório)

1. **Zero Trust → Access → Applications → Add → Self-hosted**.
2. Domínio: o do Worker (`cf-waf-panel.<sua-conta>.workers.dev` ou o domínio próprio que você configurou em `[[routes]]`).
3. Política: *Allow* → Emails / grupo do IdP (ex.: só o time de segurança). Se quiser, exija MFA.
4. Copie o **Application Audience (AUD) Tag** e o **team domain** (`<time>.cloudflareaccess.com`) para o `wrangler.toml` (`ACCESS_AUD`, `ACCESS_TEAM_DOMAIN`) e rode `npm run deploy` de novo.

O Worker **valida a assinatura do JWT do Access** em toda requisição, inclusive HTML, JS e CSS (`run_worker_first = true`). Se `ACCESS_AUD` não estiver configurado, ele **nega tudo**, ou seja, falha fechado.

> Com domínio próprio, mantenha `workers_dev = false` (padrão deste repositório) para não deixar uma segunda URL publicada.

## 4. Primeira carga

- Clique em **⟳ Sincronizar tudo** no painel, ou aguarde o cron.
- Na primeira coleta de cada zona, o painel busca `BACKFILL_HOURS` (padrão 72 h, máx. ~720 h). A Cloudflare guarda esses eventos por cerca de 31 dias. A partir daí, o histórico fica no seu D1 até `RETENTION_DAYS` (padrão 90).

## Variáveis (`wrangler.toml`)

| Variável | Uso |
|---|---|
| `ACCESS_TEAM_DOMAIN` | `<time>.cloudflareaccess.com` |
| `ACCESS_AUD` | AUD tag da aplicação do Access |
| `ALLOWED_ZONES` | Lista opcional de domínios (vírgula). Restringe ainda mais o que o painel mostra, mesmo que o token veja mais |
| `RETENTION_DAYS` | Retenção dos eventos no D1 (padrão 90 dias; os eventos têm IP e user-agent de visitantes, que são dados pessoais) |
| `ANALYSTS` | Quem pode alterar: e-mails, `@dominio.com` ou `group:<grupo do IdP>`, separados por vírgula. Vazio = todos os usuários do Access são analistas |
| `ZONE_ACL` | JSON com as zonas por usuário ou grupo, ex.: `{"group:soc":["*"],"ana@empresa.com":["exemplo.com"]}`. Vazio = todos veem todas. JSON inválido fecha tudo |
| `BACKFILL_HOURS` | Quanto buscar para trás na primeira coleta |
| `REPORT_UTC_OFFSET` | Fuso (horas em relação a UTC) dos relatórios PDF e do agendamento; padrão `-3` |
| `REPORT_RETENTION_DAYS` | Dias de guarda dos relatórios no R2 (padrão 365) |
| `CF_API_TOKEN` | **secret** (`wrangler secret put`) |

## Configurações do painel

Menu lateral **Painel → Configurações do painel** (só analistas). Os valores ficam no D1 e têm prioridade sobre o `wrangler.toml` (valem em até 1 min, sem deploy):

| Aba | O que edita |
|---|---|
| Hunting e incidentes | Allowlist do hunting (IPs exatos, um por linha) e eventos mínimos para incidente por volume |
| Dados | Retenção dos eventos (7 a 365 dias) |
| Acesso | Analistas e zonas por usuário/grupo (`ZONE_ACL`). Exige ver todas as zonas; a lista de analistas precisa incluir quem salva |
| Edição na Cloudflare | Estado da edição e as permissões de token necessárias |
| Auditoria | Toda alteração: quem, quando, antes, depois e resultado |

"Voltar ao wrangler.toml" apaga o valor salvo no painel.

## Alertas (e-mail, Teams e Slack)

Em **Configurações do painel → Alertas**. Tipos: incidente novo (severidade mínima configurável), alteração feita pelo painel (inclui acessos e a própria configuração de alertas), token da Cloudflare perto de expirar e coleta parada. Há limite de 40 alertas por hora e o mesmo incidente ou zona não se repete.

- **Teams:** webhook do *Workflows* (Power Automate). Os conectores do Office 365 foram desativados.
- **Slack:** Incoming Webhook (`https://hooks.slack.com/services/…`).
- **E-mail:** Cloudflare Email Service. Descomente `[[send_email]]` no `wrangler.toml`; no plano Free só envia para endereços verificados no Email Routing.
- As URLs dos webhooks são credenciais: o painel só mostra o host e o fim. Prefira defini-las como secrets (`wrangler secret put ALERT_TEAMS_WEBHOOK` e `ALERT_SLACK_WEBHOOK`), que têm prioridade e não ficam no D1.

## Resumo executivo (aba e primeira página do PDF)

![Resumo executivo](docs/img/resumo-executivo.png)

A aba **Resumo executivo** (primeira do menu Monitoramento) traz uma visão para quem não é da área técnica, em linguagem direta: **situação geral** (sob controle, atenção ou crítica), quatro números (tentativas de ataque, % barradas automaticamente, incidentes para a equipe e tempo até a primeira resposta contra a meta `SLA_ACK_MINUTES`), evolução por dia, de onde vêm as tentativas, **"o que merece atenção"** com a ação sugerida e a saúde de cada domínio. Alterna entre 7 e 30 dias.

O mesmo resumo é a **primeira página do relatório em PDF** (a seção técnica começa na página seguinte), então o envio semanal por e-mail já leva essa página:

![Primeira página do relatório](docs/img/relatorio-pagina-1.png)

Como é decidido: *crítica* se a proteção automática está abaixo de 85% ou há incidente crítico em aberto; *atenção* se há incidente fora da meta, tentativas suspeitas que chegaram ao site, origem acessível sem o WAF, domínio com postura abaixo de 70 ou origens que acertaram páginas reais (aba Alvos encontrados); caso contrário, *sob controle*. Não coleta nada novo: reaproveita os eventos já guardados e as métricas de incidente.

## Relatórios semanal e mensal (PDF)

Aba **Relatórios** (menu Monitoramento). O PDF é gerado no próprio Worker (pdf-lib), a partir de um modelo JSON; o idioma segue o seletor do painel.

- **Parte 1, Resumo técnico-executivo (a partir da 2ª página):** eventos analisados, mitigados, monitorados (Log) e suspeitos sem bloqueio, com variação contra o período anterior de mesma duração; índice de eficácia da proteção automática; 3 a 5 principais riscos abertos com impacto no negócio; plano de ação por prazo (curto: WAF/borda; médio: código/infraestrutura) com responsável (SecOps, Dev, Infra).
- **Parte 2, Assuntos Técnicos (começa em nova página):** distribuição por categoria (SQLi, XSS, RCE, Path Traversal, SSRF, bots/scraping, força bruta, anomalias de API/rate limit), rotas, países, ASNs e tendência diária; diagnóstico do que não foi mitigado por motivo (regra em Log, exceção, desafio resolvido, falso negativo/evasão, fora do escopo do WAF, origem exposta); evidências sanitizadas; recomendações por camada (WAF/borda e aplicação/infraestrutura); tabela de priorização Severidade × Exposição × Esforço com critério de validação.
- **Cabeçalho e rodapé:** título (Semanal/Mensal), período exato, data de geração e "Página X de Y". Tokens, senhas, cookies, e-mails e documentos saem mascarados; as rotas são normalizadas (ids viram marcadores) e as query strings mostram só os nomes dos parâmetros.
- **Período:** fechado (semana anterior de segunda a domingo; mês civil anterior) ou móvel (7/30 dias até agora), no fuso `REPORT_UTC_OFFSET` (padrão `-3`).
- **Sob demanda:** `GET /api/reports/pdf?kind=weekly|monthly&zone=<id|all>&mode=closed|rolling[&end=AAAA-MM-DD]` (PDF) e `GET /api/reports/preview` (JSON). Um relatório a cada 30 s por usuário; respeita a ACL de zonas e a proteção da cota do D1.
- **Agendado:** o cron já existente envia o semanal na segunda-feira e o mensal no 1º dia útil (segunda a sexta, sem calendário de feriados), a partir das 08h locais, em PDF anexo, com todas as zonas. Liga e desliga na própria aba (só quem vê todas as zonas altera); usa o binding `EMAIL` e o remetente da aba Alertas; sem destinatários próprios, usa os dos alertas. Cada envio entra no log de alertas e não se repete.
- Os números são **eventos de segurança amostrados pelo WAF**, não o total de requisições. A exposição direta da origem vem dos registros DNS sem proxy, e BOLA/IDOR aparece só como indício a validar por teste.
- O envio por e-mail com anexo exige o Email Sending (plano Workers Paid); a mensagem fica limitada a 5 MiB.

### Relatórios no R2, logo e fonte

Opcional, mas recomendado: com o binding `REPORTS`, cada relatório gerado (sob demanda ou agendado) é guardado em um bucket **R2 privado**, junto de dois anexos em CSV (evidências mascaradas e tabela de priorização). A lista fica na aba **Relatórios**.

```bash
npx wrangler r2 bucket create waf-reports-artifacts      # sem domínio público e sem r2.dev
# wrangler.toml:
#   [[r2_buckets]]
#   binding = "REPORTS"
#   bucket_name = "waf-reports-artifacts"
npx wrangler d1 execute cf-waf-panel --remote --file=schema.sql   # cria a tabela report_files (idempotente)
```

- **Nada é público.** O bucket só é lido pelo Worker. Os arquivos saem por `GET /api/reports/:id/download`, `GET /api/artifacts/:id/download` e `GET /api/settings/logo`, em stream, com `X-Content-Type-Options: nosniff`, `Content-Disposition` e `Cache-Control: private, no-store`. Cada pedido passa pelo Access, pelo papel (viewer/analyst) e pelo escopo de zona (`ZONE_ACL`); arquivo inexistente e arquivo fora do escopo respondem o mesmo 404. Um relatório de "todas as zonas" gerado por quem tem escopo restrito não é guardado.
- **Chaves:** `reports/weekly/{zona|all}/{AAAA-MM-DD}_{id}.pdf`, `reports/monthly/{zona|all}/{AAAA-MM}_{id}.pdf`, `artifacts/{id}/{arquivo}`, `branding/logo_{hash}.{ext}`. Os metadados (tipo, chave, MIME, tamanho, SHA-256, período, autor) ficam na tabela `report_files` do D1.
- **Retenção:** 365 dias (`REPORT_RETENTION_DAYS`); a limpeza roda junto do agendamento.
- **Auditoria:** geração, download e exclusão vão para a auditoria (`report.generate`, `report.download`, `report.delete`) sem gerar alerta; troca de logo e de fonte são `config.branding_logo` e `config.branding_font`.
- **Logo** (Configurações do painel → Aparência dos relatórios): só PNG ou JPEG, até 2 MB, validado pelos primeiros bytes do arquivo e testado ao embutir num PDF. SVG e WEBP não são aceitos. Vai na capa do PDF, numa caixa branca.
- **Fonte:** só o nome da família do Google Fonts é salvo (lista sugerida ou outro nome, validado contra o Google). O Worker baixa os TTFs (pesos 400 e 700) ao gerar o PDF e guarda em cache no R2 (ou na Cache API, sem R2); não há fonte empacotada. Se o download falhar, o PDF sai em Helvetica. A CSP libera só `fonts.googleapis.com` (estilo) e `fonts.gstatic.com` (fonte), para a pré-visualização da tela.
- Sem o binding, tudo continua funcionando: o PDF é gerado e baixado na hora, sem lista, e sem logo personalizada.
- Fonte embutida custa mais CPU do que a Helvetica: no plano Free pode estourar o limite de 10 ms; use o Workers Paid.

## Detecção e resposta (aba "SOC e detecção")

Todos os recursos abaixo funcionam sem configuração extra no que depende só dos eventos já coletados. Onde o plano, o token ou um binding não oferece o recurso, a tela mostra o aviso **"Recurso ausente devido ao plano"** (ou "configuração pendente") em vez de esconder a função.

| Recurso | O que faz | Depende de |
|---|---|---|
| Watchlist de IOCs | IP/CIDR, ASN, JA4, user-agent e caminho; importa CSV (`tipo,valor,nota`) ou STIX; retro-hunt nos eventos retidos; alerta no cron quando aparece evento novo | só dos eventos |
| Anomalias | volume 3x maior por host, país ou ASN (24 h x 24 h) e ASN nunca visto em caminho administrativo; alerta tipo `noc` | só dos eventos |
| Cobertura de regras do WAF | zonas sem ruleset gerenciado e regras novas só em Log/desativadas (emergency release); alerta tipo `drift` | regras sincronizadas |
| Page Shield | scripts de terceiros, novos na semana e suspeitos | plano com Page Shield |
| Logins no Access | falhas, países e viagem impossível | token com *Access: Audit Logs Read* em `CF_API_TOKEN_ACCESS` (opcional) e `CF_ACCOUNT_ID` |
| Decodificador | URL/base64/hex/entidades/`\u` em cadeia, JWT, user-agent, CIDR; também no detalhe do evento | local |
| Mapa MITRE | heatmap por tática e exportação de camada do ATT&CK Navigator | só dos eventos |
| Simulação de impacto | no diálogo de regra de IP, no incidente e em Ferramentas: o que a condição pegaria em 7 dias | só dos eventos |
| Métricas de SOC | MTTD, MTTA, MTTR, incidentes por severidade e idade; escalonamento se Crítica/Alta ficar sem reconhecimento após `SLA_ACK_MINUTES` (padrão 30) | só dos incidentes |
| Playbooks | checklist de contenção/erradicação/recuperação por incidente, com progresso salvo | só dos incidentes |
| Evidências e relatório de incidente | snapshot NDJSON com SHA-256 no R2 (manual e ao resolver) e PDF do incidente (linha do tempo, IOCs, MITRE, ações, recomendações) | bucket R2 (`REPORTS`) |
| Resumo por IA | sugestão do Workers AI com e-mails e IPs mascarados | descomentar `[ai]` no `wrangler.toml` (`AI_MODEL` opcional) |
| Teste de fumaça do WAF | sondas inofensivas (XSS, SQLi, traversal, `.env`, UA de scanner) nos hosts com proxy; só analistas, 1 execução a cada 10 min por zona | `ALLOW_PROBES=true` |

Observação do teste de fumaça: subrequisições de um Worker para a própria zona podem não passar pelo WAF; trate "passou" como indício e confirme com um teste externo.

## Equipe: aprovar usuários e ver o que cada um fez

1. **Aprovar a entrada:** no Cloudflare Zero Trust, inclua a pessoa (ou o grupo do IdP) na política *Allow* da aplicação do painel. Sem isso ela não chega ao painel.
2. **Definir o papel:** em *Configurações do painel → Acesso* (ou `ANALYSTS` no `wrangler.toml`), liste os analistas (e-mail, `@dominio.com` ou `group:<grupo>`). Quem entra pelo Access e não está na lista é **leitor**. Com a lista vazia, todos viram analistas; para equipe, preencha.
3. **Limitar domínios:** `ZONE_ACL` define as zonas de cada pessoa ou grupo.
4. **Acompanhar:** em *Configurações do painel → Atividade dos usuários* (analistas com acesso a todas as zonas) há a lista de usuários (papel, último acesso, país, contagens) e a linha do tempo de ações, filtrável por usuário, tipo e período, com exportação em CSV.

O que é registrado (`activity_log`): **acesso** ao painel (uma linha por 8 h), **telas** abertas, **consultas** (investigação de IP, explorador de eventos), **exportações** (CSV, PDF, downloads, camada MITRE), **alterações** (toda requisição que muda estado, com o caminho padronizado e sem o corpo) e **negados** (403). Também ficam o IP e o país de origem e o user-agent. Corpo de requisição e de resposta não são guardados, e telas/consultas repetidas em 10 min viram uma linha. A retenção é de 180 dias (`ACTIVITY_RETENTION_DAYS`). As alterações na Cloudflare continuam com antes e depois na aba **Auditoria**, e o histórico de login do Access fica nos logs do Zero Trust.

## Inventário confiável (whitelist)

![Inventário confiável](docs/img/inventario-confiavel.png)

Na aba **Inventário confiável** (grupo *Detecção e resposta*) você cadastra os IPs, faixas CIDR (IPv4, /16 ou menor) e ASNs da sua própria organização: SD-WAN, escritórios, VPN, scanners internos, monitoramento e parceiros. Cada entrada tem categoria, nome, dono, validade opcional e a **ação ao casar**:

- *Não gerar incidente*: a origem some da correlação (os eventos continuam salvos e pesquisáveis).
- *Marcar e reduzir severidade*: o incidente continua existindo, mas fica fora de campanhas e com severidade Baixa.

Entradas ativas ganham um selo verde `✓ categoria` ao lado do IP em Eventos WAF, Explorador, Kanban, investigação de IP e incidentes. O servidor **recusa bloquear ou desafiar** um IP, faixa ou ASN do inventário (a tela de regra avisa antes). Criar, editar e remover vão para a auditoria. Há importação e exportação em CSV (`valor,categoria,nome,dono,modo,validade`); só analistas com acesso a todas as zonas alteram.

## Alvos encontrados

![Alvos encontrados](docs/img/alvos-encontrados.png)

Scan automatizado quase nunca acerta uma página que existe. Em **Investigação → Alvos encontrados** o painel mostra as origens de ataque cujo acesso a um caminho **foi respondido com 2xx pela origem**, o que pode indicar que conhecem o site ou a infraestrutura:

- **Origens que acertaram:** IP, nº de caminhos específicos, acertos, tentativas, taxa de acerto e acessos a caminhos protegidos (401/403). *Indício forte* = 3 ou mais caminhos específicos distintos.
- **Caminhos específicos acertados:** host e caminho, ordenados por quantos IPs diferentes chegaram neles.
- **Hosts e subdomínios tocados:** tentativas, acertos, protegidos e inexistentes (404/410).

Não onera o banco: lê só os eventos de segurança que o painel já guarda (nenhuma tabela, coleta ou chamada nova; 4 consultas agregadas com cache e a trava de cota do D1) e **não usa tráfego de usuários legítimos**. Ignora caminhos de lista de scanner (`.env`, `wp-login.php`...) e páginas triviais (`/`, `robots.txt`), e deixa de fora as origens do Inventário confiável (IPs e ASNs; faixas CIDR só na lista de IPs). Limites: os eventos são amostrados, e se o WAF bloqueou antes de chegar à origem não dá para saber se o caminho existe.

## Importar logs do SIEM (CSV)

![Importar CSV: prévia](docs/img/importar-csv-previa.png)

Para domínios em que você não tem credencial da API, **Painel → Importar CSV do SIEM** carrega o CSV exportado do Microsoft Sentinel (tabela `Cloudflare_CL`, conector legado da Cloudflare). O navegador lê o arquivo, mostra uma prévia (linhas, domínios, período, ações, linhas ignoradas e o motivo) e envia só as colunas usadas, em blocos. Escolha o **fuso** em que o SIEM exibe as datas (padrão: Brasília, UTC-3).

- **Onde ficam os dados:** na mesma tabela `security_events` do D1, então Visão geral, Eventos, Hunting, Alvos, Explorador, Mapa e Relatórios funcionam para a zona importada. O que depende da API da Cloudflare (DNS, regras, configurações, postura, exposição, NOC, origem e desempenho, coleta automática e edição) fica oculto e é recusado pelo servidor; nenhuma chamada à Cloudflare é feita com o id de uma zona importada.
- **Sem duplicar:** reenviar o mesmo arquivo (ou um que se sobreponha) não repete eventos (chave: zona + horário + RayID + regra).
- **Adicionar e remover:** cada arquivo vira um **lote**; **Remover lote** apaga só os eventos que ele trouxe. **Remover zona** apaga tudo que tem o id da zona (eventos, lotes, incidentes e anexos, relatórios no D1 e no R2, configurações). A auditoria é mantida. Também dá para renomear a zona e criar uma zona vazia.
- **Privacidade:** e-mails, códigos OAuth, `state`, tokens e valores parecidos na query string são trocados por `***` antes de gravar. Cada importação e remoção entra na auditoria.
- **Limites:** o CSV traz uma linha por requisição, com a regra que decidiu (não uma linha por regra avaliada) e menos sinais que a API; linhas sem ação de segurança são ignoradas, a não ser que você marque a opção. Eventos mais antigos que `RETENTION_DAYS` são ignorados, e os importados seguem a retenção e a poda por tamanho como qualquer evento. Uma importação grande gasta a cota diária de escrita do D1 (o painel pausa e espera quando ela acaba). Zonas importadas não geram incidentes nem alertas automáticos.
- **Atualização do banco:** as três tabelas novas (`import_zones`, `import_batches`, `import_rays`) entram com `npm run db:init` antes do deploy (idempotente).

![Importar CSV: zonas e lotes](docs/img/importar-csv-lotes.png)

![Zona importada](docs/img/zona-importada.png)

![Zona importada: eventos WAF](docs/img/zona-importada-eventos.png)

## Kanban de incidentes

Em **Incidentes**, o botão **Kanban** mostra o quadro Novo / Em andamento / Resolvido (a escolha fica salva no navegador). Arraste um cartão para mudar o status: ele acompanha o mouse, a coluna de destino acende e ao soltar ele desliza para o lugar (Esc cancela; ou use o seletor "Mover para" do cartão). O movimento entra na linha do tempo do incidente. Soltar em *Resolvido* pede a classificação e, com o R2 configurado, preserva as evidências. Cartões Crítica/Alta sem reconhecimento além de `SLA_ACK_MINUTES` aparecem com o tempo em vermelho. Só analistas movem cartões; resolvidos só aparecem por 7 dias.

## Resumo por IA: trava e contador de gasto

O `[ai]` já vem ligado no `wrangler.toml`. A trava é **ligada por padrão** e nunca deixa o painel passar da franquia gratuita do Workers AI (10.000 Neurons por dia, zera às 00:00 UTC):

| Variável (`[vars]`) | Padrão | Efeito |
|---|---|---|
| `AI_DAILY_NEURONS` | 8000 (máx. 10000) | teto de Neurons por dia; a chamada é recusada se a estimativa estourar |
| `AI_DAILY_CALLS` | 100 | chamadas por dia, no total |
| `AI_USER_DAILY_CALLS` | 20 | chamadas por dia por usuário |
| `AI_MAX_INPUT_CHARS` / `AI_MAX_OUTPUT_TOKENS` | 4000 / 300 | tamanho do texto enviado e da resposta |
| `AI_MODEL` | `@cf/meta/llama-3.1-8b-instruct-fp8-fast` | modelo; fora da tabela de preços do painel, o gasto é estimado de forma pessimista |
| `AI_UNLIMITED` | (vazio) | `"true"` remove todos os limites; só use se aceitar pagar US$ 0,011 por 1.000 Neurons acima da franquia |

O painel mostra, na seção "Resumo por IA", os Neurons e chamadas do dia, o gasto estimado em dólar e os bloqueios, e envia um alerta ao chegar a 80% do teto. O contador é do painel; a franquia da Cloudflare vale para a conta inteira.

## Postura, exposição, NOC e auditoria da conta

- **Postura** (aba por zona): checklist com nota (TLS, WAF, DNS, SPF/DMARC, origem), achados de exposição e mudanças de configuração. Mudança feita fora do painel gera alerta `drift`.
- **Exposição**: IP de origem em registros sem proxy, SPF ou MX; CNAME órfão (DNS-over-HTTPS da Cloudflare); nomes novos em Certificate Transparency (Cert Spotter; opcional o secret `CERTSPOTTER_API_KEY`). Varredura diária às 07h UTC.
- **Login e NOC**: credential stuffing, força bruta, pico de tráfego e 5xx (GraphQL Analytics; exige permissão Analytics Read). Verificação a cada hora.
- **Audit Cloudflare** (Configurações): log de auditoria da conta; exige token com Account Settings: Read. Ações de token, membros, MFA e cobrança geram alerta `cfaudit`.

## API (uso por código)

O menu **Painel → API (uso por código)** documenta todas as rotas com exemplos em curl, Python e JavaScript. Resumo: scripts entram com um *service token* do Cloudflare Access (política **Service Auth**) enviando `CF-Access-Client-Id` e `CF-Access-Client-Secret`; chamadas que alteram estado também levam `X-Requested-With: panel`. Se `ANALYSTS` estiver preenchido, inclua a identidade do token (veja `GET /api/me`) para ele poder alterar.

## Edição na Cloudflare (opcional)

Desligada por padrão. Para ligar:

1. Dê ao token (ou a um token separado, gravado como `CF_API_TOKEN_WRITE`) só as permissões que for usar: **Firewall Services:Edit** (regras de IP), **Zone WAF:Edit** (custom rules), **Zone Settings:Edit** e **DNS:Edit**.
2. Em `[vars]`: `ALLOW_WRITE = "true"` e `npm run deploy`.

| Onde | Ação |
|---|---|
| Configuração de regras | Criar, ativar/desativar, trocar a ação e remover custom rules do WAF; criar e remover IP Access Rules |
| Nova regra do WAF | Montada por campos (país, ASN, IP/faixa, caminho, método, host; condições unidas por AND). Sem texto livre: a expressão é gerada pelo servidor. Recusa regra ampla demais, IP do inventário confiável e faixa maior que /8. Ações: block, desafio gerenciado, JS, interativo |
| Incidentes e Investigação de IP | Bloquear/desafiar IP ou ASN com validade; a ação entra no histórico do incidente |
| Configurações (zona) | Nível de segurança, Under Attack, SSL, TLS mínimo, TLS 1.3, HTTPS, HSTS e outros |
| DNS | Ligar/desligar proxy; editar conteúdo, TTL e comentário (A, AAAA, CNAME, TXT) |

Proteções: só analistas e nas zonas liberadas; confirmação com antes → depois; listas fechadas de valores; IPs do inventário confiável não podem ser bloqueados; até 30 alterações por hora por usuário; regras de IP com validade são removidas pelo cron; tudo vai para a auditoria. Para desligar na hora: `ALLOW_WRITE = "false"` e deploy.

## Bloqueio do próprio painel por IP/ASN (WAF)

Em **Configuração de regras → Nova regra do WAF**, o modelo "Bloquear este painel (só IP/ASN de confiança)" monta uma regra de WAF real na Cloudflare (não um mecanismo do Worker) restringindo o acesso ao host do painel a uma lista de IPs/ASNs de confiança. O card "Últimos logins" na mesma tela mostra os últimos 19 IPs distintos com login OK no Cloudflare Access, pra servir de ponto de partida ao preencher a lista.

- **Ação padrão: desafio gerenciado, não bloqueio.** Uma regra de WAF é avaliada antes da autenticação do Access — se a ação fosse "Bloquear", um IP novo seu (rede trocada, 4G, VPN) seria barrado antes mesmo de conseguir logar, sem chance de "aprender" esse IP. Com desafio gerenciado, quem não está na lista recebe um captcha em vez de ficar trancado de fora.
- **Auto-confiança**: a cada carregamento de página autenticado, o Worker verifica se existe uma regra com ação `managed_challenge` marcada como "Auto-confiança do painel" para o host atual e, se o IP de quem logou ainda não está na lista, acrescenta-o automaticamente (PATCH só na expressão, preservando qualquer condição de ASN). Nunca mexe numa regra com ação "Bloquear". Teto de 30 IPs por regra; cada adição vai para a Auditoria (`panel_trust.auto_add`).
- O dashboard da Cloudflare continua sendo a rede de segurança: qualquer regra criada por aqui pode ser editada ou removida por lá se algo sair do esperado.

## Segurança

- **Autenticação:** Cloudflare Access na frente e o Worker revalida o JWT (RS256, `aud`, `iss`, `exp`) em toda requisição, inclusive arquivos estáticos. Falha fechado sem `ACCESS_AUD`.
- **Papéis:** *analista* sincroniza, correlaciona, faz triagem e dá vereditos; *leitor* só consulta. O Worker recusa (403) o que o papel não permite, e a interface esconde esses botões.
- **Zonas por usuário:** `ZONE_ACL` limita zonas, incidentes, investigação de IP e o cache de respostas (a chave do cache inclui o perfil). Grupos vêm de `/cdn-cgi/access/get-identity`.
- **Ações manuais:** no máximo uma sincronização ou correlação manual a cada 5 min por usuário; a coleta automática não é afetada.
- **Erros:** respostas 5xx trazem só uma referência (ray id); o detalhe fica no log do Worker.
- **CSRF / navegador:** escrita exige `X-Requested-With: panel`; CSP restrita, `frame-ancestors 'none'`, nosniff, `no-referrer`.
- **Token:** somente leitura e limitado às zonas. Guarde só como secret `CF_API_TOKEN`; nunca em arquivo versionado.

## Observações importantes

- **Dados amostrados**: o dataset `firewallEventsAdaptive` (o mesmo da tela *Security Events*) pode ser amostrado em volumes altos. O campo `sample_interval` aparece no detalhe do evento. Para perícia com log 100% completo, a fonte continua sendo o Logpush/Sentinel.
- **Limites**: o Worker lê da API os limites da zona (`maxDuration`, `maxPageSize`, `notOlderThan`) e se ajusta a eles. Com muitos domínios ou muito volume, use o **Workers Paid**, porque o plano Free tem limites baixos de CPU e de subrequests.
- **Campos**: se algum campo estendido do GraphQL (host, método, status, ruleset) não existir para o seu plano, a coleta cai automaticamente para o conjunto básico e registra um aviso no log.
- **Desenvolvimento local**: copie `.dev.vars.example` para `.dev.vars`. O bypass do Access só funciona em `localhost`.
- **Logs**: `npx wrangler tail` ou Workers → Observability.

## Abas de análise (inspiradas no workbook "WB Cloudflare WAF - Hunting & Security")

| Aba | O que mostra |
|---|---|
| Ações e regras | ações por produto, regras mais acionadas, regras em **log** candidatas a promoção, **exceções** (skip/allow) que deixaram passar sinal de ataque, eficácia dos challenges por host |
| Hunting | **matriz MITRE ATT&CK** (24 técnicas por tática), sinais do WAF (Attack Score, Bot Score, JA4, credenciais vazadas), **triagem de IPs por severidade** (Crítica/Alta/Média/Baixa), payloads, sondagem de arquivos sensíveis, ferramentas por user-agent, força bruta e picos de volume |
| Investigação de IP | cruza todos os domínios: linha do tempo, ações, paths, regras, UAs, técnicas, IPs do mesmo ASN e links para AbuseIPDB/VirusTotal/GreyNoise/Shodan/Radar |
| Origem e desempenho | consulta **ao vivo** (`httpRequestsAdaptiveGroups`): status HTTP, erros 52x por host, paths lentos, cache, TLS, protocolo, hosts e países — depende do plano da zona |
| Saúde da ingestão | estado da coleta por domínio, eventos por hora, erros, configuração |

### Explorador de eventos

Aba **Explorador de eventos**: consultas no estilo KQL sobre os eventos coletados, por exemplo `action == block and country in (CN, RU) and path contains ".env"`. Operadores: `== != contains !contains startswith endswith in !in > >= < <=`, `has` (técnica MITRE e sinais de hunting), `and`, `or`, `not` e parênteses. Há consultas prontas (passes com origem 2xx, Attack Score baixo que passou, Tor, web shells...), resumo por campo (contagem, IPs distintos, % mitigado), histograma, colunas escolhíveis, filtro por clique na tabela, exportação CSV e consultas salvas por zona (analistas).

Proteção contra injeção de SQL (`src/explorer.ts`): o texto digitado nunca vira SQL. Um tokenizador e um parser próprios o transformam em árvore; nomes de campo e operadores vêm de um catálogo fechado; todo valor segue como parâmetro vinculado; `by` e `sort` só aceitam nomes do catálogo; há limites de tamanho, condições, valores em listas e aninhamento; `LIKE` escapa `%`, `_` e `\`.

O motor de hunting (`src/hunting.ts`) classifica cada evento na coleta (colunas `hunt_flags`, `mitre`, `hunt_match`) com duas fontes de sinal: listas de padrões sobre caminho, query e user-agent, e os sinais calculados pelo próprio WAF da Cloudflare (WAF Attack Score geral/SQLi/XSS/RCE, Bot Score, JA4, classe do IP, credenciais vazadas e o produto que gerou o evento). Cada detecção vira uma técnica do MITRE ATT&CK, mostrada em uma matriz por tática. Origens conhecidas ficam no Inventário confiável.

Técnicas cobertas (só as que um WAF consegue observar em HTTP): T1595.001/.002/.003, T1592.002, T1190, T1133, T1078, T1059 (.001/.003/.004/.007), T1105, T1505.003, T1027, T1090.003, T1110 (.001/.003/.004), T1552.001/.005, T1499 e T1499.002.

Os sinais do WAF dependem do plano da zona. A coleta pede todos os campos e, se a API recusar algum, ignora só aquele; a aba Hunting mostra a cobertura de cada sinal.

> Limitação: os eventos vêm da GraphQL (`firewallEventsAdaptive`), ou seja, só requisições que **acionaram** algum produto de segurança. Attack Score, Bot Score e JA4 por requisição exigem o Logpush `http_requests` (Enterprise).

## Incidentes (estilo Microsoft Defender XDR)

A aba **Incidentes** agrupa eventos correlacionados por dois critérios, ambos ativos:
- **por IP** — um IP com sinal de ataque (payload, arquivo sensível, scanner, resposta 2xx a requisição suspeita) ou volume acima de `INCIDENT_MIN_EVENTS` (50);
- **campanha** — mesmo ASN + mesma ferramenta/user-agent vindo de 3+ IPs. IPs de uma campanha só ganham incidente próprio se forem Críticos/Altos.

Cada incidente tem: história do ataque (grafo Sankey IP → host → regra → desfecho e linha do tempo), alertas, ativos, evidências com **veredito** (malicioso/suspeito/limpo), **status / responsável / classificação**, comentários e histórico de atividades (com o e-mail do Access), incidentes semelhantes e a **expressão de regra de bloqueio** pronta para copiar (o token é somente leitura). A correlação roda na coleta do início de cada hora ou pelo botão "Correlacionar agora".

Sankeys também em: Visão geral (país → ASN → host → desfecho), Hunting (técnica → host → desfecho) e Ações e regras (produto → ação → resposta da origem).

## Recursos avançados (ativação automática por plano)

A aba **Recursos avançados** testa, por zona e a cada 24 h, cada recurso de plano superior consultando a dimensão correspondente do `httpRequestsAdaptiveGroups` (consulta mínima, `limit: 1`). O que a zona tiver contratado é liberado sem mudança de código:

| Recurso | Campo | Requisito |
|---|---|---|
| WAF Attack Score (geral, classe) + lacuna de cobertura | `wafAttackScore`, `wafAttackScoreClass` | Business ou Enterprise |
| Attack Score SQLi / XSS / RCE | `wafSqliAttackScore`, `wafXssAttackScore`, `wafRceAttackScore` | Enterprise |
| Bot Score, origem, bots verificados, hosts mais automatizados | `botScore`, `botScoreSrcName`, `verifiedBotCategory` | Bot Management |
| Fingerprints JA4 / JA3 | `ja4`, `ja3Hash` | Bot Management |
| Credenciais vazadas | `leakedCredentialCheckResult` | detecção ativada |
| Classe do IP | `clientIPClass` | conforme o plano |

## Logout

Botão **Sair** (cabeçalho e rodapé do menu) → `/cdn-cgi/access/logout`, tratado pela própria Cloudflare: apaga o cookie do aplicativo e revoga a sessão do Access. Se a sessão expirar, o painel mostra um aviso para entrar de novo.

## Limites do plano gratuito (proteções embutidas)

O painel mede o próprio consumo (`meta.rows_read`, `rows_written`, `size_after` de cada consulta) e guarda o total do dia em `usage_daily`. Os limites do D1 são **da conta inteira**, então ele usa no máximo `USAGE_SHARE` (padrão 70%).

| Recurso (Free) | Limite | Proteção |
|---|---|---|
| D1 linhas escritas | 100 mil/dia | ~4 escritas por evento (linha + índices) · modo **econômico** em 50% (só mitigados/suspeitos) · **pausa** em 85% · configuração só regravada quando muda (hash) · 3 índices removidos |
| D1 linhas lidas | 5 milhões/dia | cache de 5 min nos relatórios · estimativa de custo antes de cada relatório (recusa se usar >25% do que resta) · relatórios suspensos em 90% · consultas só por índice |
| D1 tamanho | 500 MB/banco | limpeza automática dos eventos mais antigos a partir de 75% até 65%, nunca apagando as últimas `MIN_KEEP_HOURS` · retenção por idade via índice |
| Subrequests | 50 por execução | orçamento de 45 por execução, lotes grandes, rodízio de zonas (o que não couber fica para a próxima) |
| CPU | 10 ms por execução | no máximo `MAX_EVENTS_PER_RUN` (1.500) eventos por execução |
| Cron Triggers | 5 por conta | usa só 1 |
| API / GraphQL | 1.200 e ~300 req/5 min | ~2 consultas por zona a cada 10 min · aba de tráfego com cache de 5 min |

No plano gratuito, passar de um limite **não gera cobrança**: as consultas falham até 00:00 UTC. As proteções existem para o painel continuar funcionando. Se a conta estiver no Workers Paid, aumente os limites nas variáveis (`D1_*`, `SUBREQUEST_BUDGET`, `MAX_EVENTS_PER_RUN`).

Variáveis opcionais (padrões do plano gratuito): `D1_READS_PER_DAY`, `D1_WRITES_PER_DAY`, `D1_MAX_DB_MB`, `USAGE_SHARE`, `SUBREQUEST_BUDGET`, `MAX_EVENTS_PER_RUN`, `EVENTS_PAGE_SIZE`, `MAX_LAG_HOURS`, `MIN_KEEP_HOURS`.

## Interface (Kumo)

O painel usa o **Kumo** (`@cloudflare/kumo`), o design system open source da Cloudflare (React + Base UI + Tailwind 4), com tema claro/escuro e os gráficos `TimeseriesChart` (ECharts).

```bash
npm run build      # gera public/ a partir de web/
npm run deploy     # build + wrangler deploy
npm run dev:web    # Vite com hot reload (use junto com `npx wrangler dev`)
```

### Ambiente de desenvolvimento com dados fictícios

Para testar ou refazer as capturas de tela sem tocar na conta real, rode o painel localmente com dados inventados (domínios `exemplo.com.br`, IPs de documentação RFC 5737):

```bash
# 1. wrangler.toml local sem os bindings remotos (AI, EMAIL), sem rota e sem Access; .dev.vars com DEV_BYPASS_ACCESS=true e um CF_API_TOKEN qualquer
# 2. gerar e carregar os dados fictícios no D1 local
npx esbuild scripts/seed-demo.ts --bundle --platform=node --format=esm --outfile=/tmp/seed-demo.mjs
node /tmp/seed-demo.mjs > /tmp/seed-demo.sql
npx wrangler d1 execute cf-waf-panel --local --file=/tmp/seed-demo.sql
npx wrangler dev --local --ip 127.0.0.1
```

O `DEV_BYPASS_ACCESS` só vale em `localhost`/`127.0.0.1`; nunca o ligue em produção. Telas que dependem da API da Cloudflare (DNS, regras, origem, NOC) não têm dados reais nesse modo.


## Estrutura

```
scripts/setup.sh   instalação assistida (pede confirmação a cada passo)
wrangler.toml     bindings, cron, vars
schema.sql        tabelas do D1 (tudo com zone_id)
shared/en.ts      dicionário pt → en (usado pela interface e pelo Worker)
src/index.ts      entrada: fetch (Access + roteamento) e scheduled (cron)
src/i18n.ts       idioma das respostas do servidor (X-Lang) e dos alertas
src/access.ts     validação do JWT do Cloudflare Access (RS256 / JWKS)
src/cf.ts         cliente REST v4 + GraphQL
src/sync.ts       coleta: zonas, DNS, rulesets, IP rules, settings, eventos
src/api.ts        rotas /api/* (consultas no D1, CSV)
src/reports/      relatórios PDF: aggregate (D1), analyze (achados), pdf (pdf-lib), index (agenda e e-mail)
src/storage.ts    R2 privado: guardar, listar, entregar em stream, auditar e limpar arquivos
src/branding.ts   logo (validação) e fonte do Google Fonts para os PDFs
web/              código do painel (React + Kumo) → build em public/
web/src/i18n.ts   idioma da interface (PT/EN), formatos e nomes de países
public/           saída do build (não editar à mão)
```
