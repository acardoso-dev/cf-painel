# Detecção e resposta

[← Voltar ao README.md](../../README.md)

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
| Resumo por IA | sugestão com e-mails e IPs mascarados; Workers AI (padrão, grátis) ou Anthropic/OpenAI/Gemini | descomentar `[ai]` no `wrangler.toml`, ou trocar o provedor em Configurações do painel → IA |
| Teste de fumaça do WAF | sondas inofensivas (XSS, SQLi, traversal, `.env`, UA de scanner) nos hosts com proxy; só analistas, 1 execução a cada 10 min por zona | `ALLOW_PROBES=true` |

Observação do teste de fumaça: subrequisições de um Worker para a própria zona podem não passar pelo WAF; trate "passou" como indício e confirme com um teste externo.

## Equipe: aprovar usuários e ver o que cada um fez

1. **Aprovar a entrada:** no Cloudflare Zero Trust, inclua a pessoa (ou o grupo do IdP) na política *Allow* da aplicação do painel. Sem isso ela não chega ao painel.
2. **Definir o papel:** em *Configurações do painel → Acesso* (ou `ANALYSTS` no `wrangler.toml`), liste os analistas (e-mail, `@dominio.com` ou `group:<grupo>`). Quem entra pelo Access e não está na lista é **leitor**. Com a lista vazia e a edição desligada, todos viram analistas; com `ALLOW_WRITE="true"`, a lista vazia deixa todos como leitores. Preencha sempre com e-mails explícitos.
3. **Limitar domínios:** `ZONE_ACL` define as zonas de cada pessoa ou grupo.
4. **Acompanhar:** em *Configurações do painel → Atividade dos usuários* (analistas com acesso a todas as zonas) há a lista de usuários (papel, último acesso, país, contagens) e a linha do tempo de ações, filtrável por usuário, tipo e período, com exportação em CSV.

O que é registrado (`activity_log`): **acesso** ao painel (uma linha por 8 h), **telas** abertas, **consultas** (investigação de IP, explorador de eventos), **exportações** (CSV, PDF, downloads, camada MITRE), **alterações** (toda requisição que muda estado, com o caminho padronizado e sem o corpo) e **negados** (403). Também ficam o IP e o país de origem e o user-agent. Corpo de requisição e de resposta não são guardados, e telas/consultas repetidas em 10 min viram uma linha. A retenção é de 180 dias (`ACTIVITY_RETENTION_DAYS`). As alterações na Cloudflare continuam com antes e depois na aba **Auditoria**, e o histórico de login do Access fica nos logs do Zero Trust.

## Inventário confiável (whitelist)

![Inventário confiável](../img/inventario-confiavel.png)

Na aba **Inventário confiável** (grupo *Detecção e resposta*) você cadastra os IPs, faixas CIDR (IPv4, /16 ou menor) e ASNs da sua própria organização: SD-WAN, escritórios, VPN, scanners internos, monitoramento e parceiros. Cada entrada tem categoria, nome, dono, validade opcional e a **ação ao casar**:

- *Não gerar incidente*: a origem some da correlação (os eventos continuam salvos e pesquisáveis).
- *Marcar e reduzir severidade*: o incidente continua existindo, mas fica fora de campanhas e com severidade Baixa.

Entradas ativas ganham um selo verde `✓ categoria` ao lado do IP em Eventos WAF, Explorador, Kanban, investigação de IP e incidentes. O servidor **recusa bloquear ou desafiar** um IP, faixa ou ASN do inventário (a tela de regra avisa antes). Criar, editar e remover vão para a auditoria. Há importação e exportação em CSV (`valor,categoria,nome,dono,modo,validade`); só analistas com acesso a todas as zonas alteram.

## Alvos encontrados

![Alvos encontrados](../img/alvos-encontrados.png)

Scan automatizado quase nunca acerta uma página que existe. Em **Investigação → Alvos encontrados** o painel mostra as origens de ataque cujo acesso a um caminho **foi respondido com 2xx pela origem**, o que pode indicar que conhecem o site ou a infraestrutura:

- **Origens que acertaram:** IP, nº de caminhos específicos, acertos, tentativas, taxa de acerto e acessos a caminhos protegidos (401/403). *Indício forte* = 3 ou mais caminhos específicos distintos.
- **Caminhos específicos acertados:** host e caminho, ordenados por quantos IPs diferentes chegaram neles.
- **Hosts e subdomínios tocados:** tentativas, acertos, protegidos e inexistentes (404/410).

Não onera o banco: lê só os eventos de segurança que o painel já guarda (nenhuma tabela, coleta ou chamada nova; 4 consultas agregadas com cache e a trava de cota do D1) e **não usa tráfego de usuários legítimos**. Ignora caminhos de lista de scanner (`.env`, `wp-login.php`...) e páginas triviais (`/`, `robots.txt`), e deixa de fora as origens do Inventário confiável (IPs e ASNs; faixas CIDR só na lista de IPs). Limites: os eventos são amostrados, e se o WAF bloqueou antes de chegar à origem não dá para saber se o caminho existe.

## Importar logs do SIEM (CSV)

![Importar CSV: prévia](../img/importar-csv-previa.png)

Para domínios em que você não tem credencial da API, **Painel → Importar CSV do SIEM** carrega o CSV exportado do Microsoft Sentinel (tabela `Cloudflare_CL`, conector legado da Cloudflare). O navegador lê o arquivo, mostra uma prévia (linhas, domínios, período, ações, linhas ignoradas e o motivo) e envia só as colunas usadas, em blocos. Escolha o **fuso** em que o SIEM exibe as datas (padrão: Brasília, UTC-3).

- **Onde ficam os dados:** na mesma tabela `security_events` do D1, então Visão geral, Eventos, Hunting, Alvos, Explorador, Mapa e Relatórios funcionam para a zona importada. O que depende da API da Cloudflare (DNS, regras, configurações, postura, exposição, NOC, origem e desempenho, coleta automática e edição) fica oculto e é recusado pelo servidor; nenhuma chamada à Cloudflare é feita com o id de uma zona importada.
- **Sem duplicar:** reenviar o mesmo arquivo (ou um que se sobreponha) não repete eventos (chave: zona + horário + RayID + regra).
- **Adicionar e remover:** cada arquivo vira um **lote**; **Remover lote** apaga só os eventos que ele trouxe. **Remover zona** apaga tudo que tem o id da zona (eventos, lotes, incidentes e anexos, relatórios no D1 e no R2, configurações). A auditoria é mantida. Também dá para renomear a zona e criar uma zona vazia.
- **Privacidade:** e-mails, códigos OAuth, `state`, tokens e valores parecidos na query string são trocados por `***` antes de gravar. Cada importação e remoção entra na auditoria.
- **Limites:** o CSV traz uma linha por requisição, com a regra que decidiu (não uma linha por regra avaliada) e menos sinais que a API; linhas sem ação de segurança são ignoradas, a não ser que você marque a opção. Eventos mais antigos que `RETENTION_DAYS` são ignorados, e os importados seguem a retenção e a poda por tamanho como qualquer evento. Uma importação grande gasta a cota diária de escrita do D1 (o painel pausa e espera quando ela acaba). Zonas importadas não geram incidentes nem alertas automáticos.
- **Atualização do banco:** as três tabelas novas (`import_zones`, `import_batches`, `import_rays`) entram com `npm run db:init` antes do deploy (idempotente).

![Importar CSV: zonas e lotes](../img/importar-csv-lotes.png)

![Zona importada](../img/zona-importada.png)

![Zona importada: eventos WAF](../img/zona-importada-eventos.png)

## Kanban de incidentes

Em **Incidentes**, o botão **Kanban** mostra o quadro Novo / Em andamento / Resolvido (a escolha fica salva no navegador). Arraste um cartão para mudar o status: ele acompanha o mouse, a coluna de destino acende e ao soltar ele desliza para o lugar (Esc cancela; ou use o seletor "Mover para" do cartão). O movimento entra na linha do tempo do incidente. Soltar em *Resolvido* pede a classificação e, com o R2 configurado, preserva as evidências. Cartões Crítica/Alta sem reconhecimento além de `SLA_ACK_MINUTES` aparecem com o tempo em vermelho. Só analistas movem cartões; resolvidos só aparecem por 7 dias.

## Resumo por IA: provedor, trava e contador de gasto

O `[ai]` já vem ligado no `wrangler.toml`, usando **Workers AI** por padrão — grátis até a franquia (10.000 Neurons por dia, zera às 00:00 UTC). A trava vem **ligada por padrão** e nunca deixa o painel passar dela:

| Variável (`[vars]`) | Padrão | Efeito |
|---|---|---|
| `AI_DAILY_NEURONS` | 8000 (máx. 10000) | teto de Neurons por dia (só Workers AI); a chamada é recusada se a estimativa estourar |
| `AI_DAILY_USD_EXTERNAL` | 2.00 | teto em US$ por dia para um provedor pago (Anthropic/OpenAI/Gemini), separado da franquia acima |
| `AI_DAILY_CALLS` | 100 | chamadas por dia, no total, qualquer provedor |
| `AI_USER_DAILY_CALLS` | 20 | chamadas por dia por usuário |
| `AI_MAX_INPUT_CHARS` / `AI_MAX_OUTPUT_TOKENS` | 4000 / 300 | tamanho do texto enviado e da resposta |
| `AI_UNLIMITED` | (vazio) | `"true"` remove todos os limites; só use se aceitar pagar acima da franquia/teto |

O painel mostra, na seção "Resumo por IA" (e em **Configurações do painel → IA**), o provedor e modelo em uso, o consumo do dia (Neurons ou US$, conforme o provedor) e os bloqueios, e envia um alerta ao chegar a 80% do teto. O contador é do painel; a franquia/teto vale para a conta inteira.

### Usar Claude, Gemini ou OpenAI em vez do Workers AI

Em **Configurações do painel → IA**, troque "Provedor de IA" para `anthropic`, `openai` ou `gemini` e, se quiser, preencha "Modelo" com o nome exato do modelo (vazio usa uma sugestão: `claude-haiku-4-5`, `gpt-4o-mini` ou `gemini-2.0-flash`). Isso só funciona depois de gravar o secret correspondente (nunca em `wrangler.toml`, sempre como secret):

```
npx wrangler secret put ANTHROPIC_API_KEY
npx wrangler secret put OPENAI_API_KEY
npx wrangler secret put GEMINI_API_KEY
```

A mesma tela mostra se o secret do provedor escolhido já está gravado. Trocar de provedor não mexe no gasto já contado dos outros — cada provedor pago tem sua própria linha de contagem diária.

## Postura, exposição, NOC e auditoria da conta

- **Postura** (aba por zona): checklist com nota (TLS, WAF, DNS, SPF/DMARC, origem), achados de exposição e mudanças de configuração. Mudança feita fora do painel gera alerta `drift`.
- **Exposição**: IP de origem em registros sem proxy, SPF ou MX; CNAME órfão (DNS-over-HTTPS da Cloudflare); nomes novos em Certificate Transparency (Cert Spotter; opcional o secret `CERTSPOTTER_API_KEY`). Varredura diária às 07h UTC.
- **Login e NOC**: credential stuffing, força bruta, pico de tráfego e 5xx (GraphQL Analytics; exige permissão Analytics Read). Verificação a cada hora.
- **Audit Cloudflare** (Configurações): log de auditoria da conta; exige token com Account Settings: Read. Ações de token, membros, MFA e cobrança geram alerta `cfaudit`.

