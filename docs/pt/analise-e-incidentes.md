# Análise e incidentes

[← Voltar ao README.md](../../README.md)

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

