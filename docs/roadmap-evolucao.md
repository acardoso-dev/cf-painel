# Roadmap de evolução

Estado de cada ideia: **protótipo** (já funciona no ambiente de dev, aguardando push/deploy) ou **plano** (desenho pronto, sem código).

| # | Ideia | Estado |
|---|-------|--------|
| 1 | Busca global ampliada | Protótipo |
| 2 | Filtros salvos | Protótipo (localStorage) |
| 3 | Grafo: lembrar expansão, abrir o IP mais perigoso | Protótipo; agrupar por host = plano |
| 4 | Kanban: filtros, "Assumir", meus incidentes | Protótipo; SLA visual no cartão = plano |
| 5 | Alerta de SLA estourado (Teams/Slack/e-mail) | Protótipo |
| 6 | Bloqueio em lote dos IPs do incidente | Protótipo |
| 7 | Reputação enriquecida (Tor, nuvem, VPN) | Protótipo |
| 8 | Linha de base e anomalia | Protótipo |
| 9 | Comparativo entre períodos | Protótipo (resumo executivo); relatório PDF = plano |
| 10 | Relatório por domínio com destinatários próprios | Plano |
| 11 | Saúde da coleta | Protótipo (atraso por zona, uso do Workers AI) |
| 13 | Testes automatizados | Protótipo (`npm test`, 26 testes) |
| 14 | Consumo e volumetria (banda, uploads grandes, picos) | Protótipo (dados fictícios no dev; consulta real à Cloudflare ainda não validada) |

## 1. Busca global ampliada
**Feito:** atalhos `/` e Ctrl/Cmd+K, histórico local, seções de eventos, regras do WAF, DNS, lista de confiáveis e incidentes (`GET /api/search`). A lista de confiáveis só aparece para quem vê todas as zonas.
**Próximo:** busca por ID de regra e por Ray ID direto no topo da lista; destacar o termo nos resultados.

## 2. Filtros salvos
**Feito:** conjuntos nomeados em Eventos, guardados no navegador (`events-filter-sets`).
**Plano para compartilhar com o time:** tabela `saved_filters(id, owner, scope, page, name, json, created_at)`; `scope` = `private` ou `team`; rotas `GET/POST/DELETE /api/filters`; migração apenas aditiva (`CREATE TABLE IF NOT EXISTS` no `schema.sql`, depois `npm run db:init`). Respeitar o ACL de zonas: filtro que cite zona fora do escopo do leitor é ocultado. Importar os filtros do localStorage na primeira abertura.

## 3. Grafo de ataque
**Feito:** árvore recolhida por padrão, lembra a expansão por domínio (sessionStorage), botão "Abrir o mais perigoso".
**Plano — agrupar alvos por host:** quando um IP tem mais de 8 paths, mostrar um nó "host (N paths)" e só expandir os paths ao clicar. Mudança só no front (`AttackGraph.tsx`): inserir nível intermediário `host` entre IP e path, com a mesma lógica de `kids/parents`. Critério de pronto: grafo com 500 nós abre com menos de 40 visíveis.

## 4. Kanban
**Feito:** filtros (severidade, responsável, tipo), "Meus incidentes", botão "Assumir".
**Plano — SLA no cartão:** mostrar um contador regressivo para incidentes `new` de severidade Crítica/Alta (usar `SLA_ACK_MINUTES`), vermelho depois de estourar. Sem mudança no servidor.

## 5. Notificação de SLA estourado
**Feito:** novo tipo de alerta `sla` em `runAlertChecks`: incidente `new`, Crítica/Alta, mais velho que `SLA_ACK_MINUTES` (padrão 30) e com até 7 dias; um aviso por incidente (dedupe 7 dias). Sai pelos canais já configurados (Teams, Slack, e-mail).
**Próximo:** webhook genérico (JSON assinado com HMAC) como quarto canal; reaviso a cada 2 h enquanto não houver responsável (hoje avisa uma vez).

## 6. Bloqueio em lote
**Feito:** botão "Bloquear os N IPs" no incidente com prévia (dry-run): cada IP aparece como "será bloqueado", "já bloqueado" ou "confiável (recusado)"; escolha de validade; auditoria igual à de uma regra isolada (`POST /api/zones/:id/write/ip-rules-bulk`, máximo 25 IPs).
**Cuidados mantidos:** IP da lista de confiáveis é sempre recusado; só funciona com `ALLOW_WRITE` ligado e perfil analista; zonas importadas não aceitam.

## 7. Reputação enriquecida
**Feito:** selo Tor (lista de saída oficial, cache de 6 h), nuvem e VPN/proxy (por nome do ASN). Aparece na tabela de IPs do incidente e na investigação de IP (`GET /api/reputation?ips=`).
**Limite:** a classificação por nome do ASN é heurística; Tor depende de a lista estar acessível.
**Próximo:** lista própria de ASNs de nuvem editável em Configurações.

## 8. Linha de base e anomalia
**Feito:** compara as últimas 3 horas completas com as mesmas horas dos 14 dias anteriores (mediana + MAD); sinaliza quando passa de 2x o normal e do limite estatístico, com pelo menos 5 amostras e 30 eventos. Tabela em SOC → Detecção.
**Próximo:** transformar a anomalia em alerta (tipo `baseline`, dedupe por zona/dia) e permitir ajustar o fator por zona.

## 9. Comparativo entre períodos
**Feito:** tabela "Comparativo com o período anterior" no resumo executivo (tentativas, barradas, monitoradas, sem bloqueio, suspeitas, IPs) com setas e cor.
**Plano — PDF:** levar a mesma tabela para a primeira página do relatório (`src/reports/pdf.ts`), usando `summary.compare`, que já vem no modelo.

## 10. Relatório por domínio com destinatários próprios
**Plano.**
- Tabela `report_targets(zone_id, kind, to_list, enabled, updated_by, updated_at)`; sem linha = usa os destinatários globais atuais.
- `runScheduledReports` percorre as zonas com linha ativa e gera um PDF por zona (`zones: [id]`, `allowed` = esse id), enviando só para a lista daquela zona. O PDF nunca mistura domínios.
- Tela: em Relatórios, uma linha por domínio com chave liga/desliga e campo de e-mails (validação `EMAIL_RE`).
- Segurança: só quem vê todas as zonas edita; limite de 10 destinatários por zona; auditoria de quem alterou; reaproveitar `reportRateLimit`.
- Custo: um PDF por zona consome cota de D1; limitar a 6 zonas por execução do cron e enfileirar o resto.
- Antes de ligar, resolver o anexo vazio do e-mail (teste base64 x binário em `/api/reports/test-email`).

## 11. Saúde da coleta
**Feito:** coluna "Atraso da coleta" por domínio (verde até 1 h, amarelo até 3 h, vermelho acima) e selo de uso do Workers AI no dia. Cotas do D1, tamanho do banco e erros do cron já existiam.
**Próximo:** histórico de erros do cron em tabela própria e alerta quando uma zona passa de 3 h de atraso.

## 13. Testes automatizados
**Feito:** `npm test` (vitest) com 21 testes: leitor de CSV, datas, mascaramento de query, linha de base, reputação e classificador do Hunting.
**Próximo:** testes de rotas com `@cloudflare/vitest-pool-workers` e D1 em memória; rodar `npm test` e `npm run typecheck` no CI do GitHub.

## 14. Consumo e volumetria
**Feito:** aba "Consumo e volumetria" (`GET /api/zones/:id/volume?hours=`). Lê `httpRequestsAdaptiveGroups` (bytes de resposta e de requisição) e mostra recursos e IPs que mais consomem banda, maiores envios (POST/PUT/PATCH) e banda por hora com picos acima de 3x a mediana. Só leitura, nada no D1. Sinais: concentra a banda (25%), envio grande (256 KB por requisição) e resposta grande (5 MB por requisição). Análise pura em `shared/volume.ts`, com testes.
**Por que ficou fora dos Eventos:** `security_events` só guarda o que o WAF registrou; tráfego normal e volumoso não aparece lá e não há coluna de bytes.
**Pendente para validar:** rodar as 5 consultas contra a API real (nomes de campos como `clientCountryName` e ordenação por `sum_edgeRequestBytes`) e ajustar limites com o tráfego real. Zonas de planos menores podem não expor todos os campos.
**Próximo:** ligar um alerta de banda (hora acima de 3x a mediana ou um IP com mais de 50% da banda) e abrir a Investigação de IP a partir da linha; bytes por IP dentro do incidente.

## 15. Tela única "Tráfego e desempenho"
**Feito:** os itens do menu "Origem e desempenho", "Login e NOC" e "Consumo e volumetria" viraram uma tela só, com três abas: Desempenho e origem, Login e abuso, Banda e volume. A aba escolhida é lembrada na sessão. Nenhuma consulta mudou, só a navegação (`web/src/TrafficHub.tsx`).
**Próximo:** período único para as três abas (hoje só a primeira usa o seletor do topo) e atalho de uma aba para a outra a partir de um IP.

## 16. Dados novos da API (DNS Analytics, Turnstile, autenticação de e-mail)
**Feito (protótipo):**
- **Consultas DNS** (aba DNS): `GET /api/zones/:id/dns-queries` lê `dnsAnalyticsAdaptiveGroups` por resposta, tipo e nome, com destaque para NXDOMAIN (enumeração de subdomínios).
- **Turnstile** (aba em Tráfego e desempenho): `GET /api/zones/:id/turnstile` lê `turnstileAdaptiveGroups` no nível da conta (desafios emitidos, resolvidos, falhos, taxa de resolução).
- **Autenticação de e-mail** (aba DNS): `GET /api/zones/:id/mail-auth` analisa SPF, DMARC e DKIM nos registros DNS já guardados no D1, sem consulta externa. Regras em `shared/mailauth.ts`, com testes.
**Não validado:** as consultas de DNS e Turnstile usam os nomes de campo da documentação pública (`queryName`, `queryType`, `responseCode`, `eventType`) e nunca rodaram contra a API real; no dev usam dados fictícios. Se a Cloudflare recusar algum campo, a tela mostra a mensagem de erro dela.
**Limites do SPF:** `include:` e `redirect=` não são seguidos, então o limite de 10 consultas é uma estimativa.
**Próximo:** relatórios DMARC (`dmarcReportsSourcesAdaptiveGroups`, quem envia em nome do domínio; campos ainda desconhecidos, exige introspecção), alerta de NXDOMAIN alto e a varredura de introspecção por conta.
