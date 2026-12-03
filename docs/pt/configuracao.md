# Configurações do painel

[← Voltar ao README.md](../../README.md)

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

![Resumo executivo](../img/resumo-executivo.png)

A aba **Resumo executivo** (primeira do menu Monitoramento) traz uma visão para quem não é da área técnica, em linguagem direta: **situação geral** (sob controle, atenção ou crítica), quatro números (tentativas de ataque, % barradas automaticamente, incidentes para a equipe e tempo até a primeira resposta contra a meta `SLA_ACK_MINUTES`), evolução por dia, de onde vêm as tentativas, **"o que merece atenção"** com a ação sugerida e a saúde de cada domínio. Alterna entre 7 e 30 dias.

O mesmo resumo é a **primeira página do relatório em PDF** (a seção técnica começa na página seguinte), então o envio semanal por e-mail já leva essa página:

![Primeira página do relatório](../img/relatorio-pagina-1.png)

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

