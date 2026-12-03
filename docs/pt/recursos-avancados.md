# Recursos avançados

[← Voltar ao README.md](../../README.md)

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

