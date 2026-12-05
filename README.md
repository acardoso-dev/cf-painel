<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-dark.svg">
  <img alt="cf-painel" src="assets/brand/logo.svg" height="64">
</picture>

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
- **Relatórios em PDF** (semanal e mensal): Resumo Executivo e Assuntos Técnicos, sob demanda ou agendados por e-mail, com a logo e a fonte (Google Fonts) escolhidas no painel e, opcionalmente, guardados em um bucket **R2 privado**. Veja [Configurações do painel](docs/pt/configuracao.md).

```
 Conta dos admins (zonas)            Sua conta
 ┌──────────────────────┐   API    ┌──────────────────────────────────────┐
 │ api.cloudflare.com   │◀─────────│ Worker (cron 10 min / 1 h)           │
 │  REST + GraphQL      │  token   │   ├─ grava no D1                      │
 └──────────────────────┘ read-only│   └─ serve o painel + /api/*          │
                                   │ Cloudflare Access na frente + JWT    │
                                   └──────────────────────────────────────┘
```

## Vídeo de demonstração

<video src="docs/video/painel-waf-demo.mp4" poster="docs/img/video-demo.png" controls muted width="100%">
  <a href="docs/video/painel-waf-demo.mp4"><img src="docs/img/video-demo.png" alt="Vídeo de demonstração do painel (4min39s)"></a>
</video>

Demonstração narrada de 4min39s, gravada no ambiente local com dados fictícios (`npm run demo:seed` e `npm run demo`, veja [Desenvolvimento](docs/pt/desenvolvimento.md)). O arquivo `.mp4` fica na [release demo-video](https://github.com/acardoso-dev/cf-painel/releases/tag/demo-video).

## Idiomas

O painel é **multi-idioma: português (padrão) e inglês**, por escolha de cada usuário.

- **Troca**: botão **PT / EN** no rodapé do menu lateral. A escolha fica no navegador (`localStorage`, chave `panel.lang`) e a página recarrega no novo idioma. O padrão é português.
- **O que é traduzido**: toda a interface, datas e números (`pt-BR` / `en-US`), nomes de países (via `Intl`) e os textos gerados pelo servidor (erros, achados de postura, descrições das técnicas MITRE, consultas prontas do explorador, rótulos das configurações). A interface envia o cabeçalho `X-Lang` (`pt` ou `en`) e o Worker responde nesse idioma; o cache de respostas é separado por idioma.
- **Alertas e tarefas agendadas**: no cron não há usuário, então seguem uma configuração do painel: **Configurações do painel → Alertas → Idioma dos alertas**. Vale para Slack/Teams/e-mail e para os textos gerados pelo cron (títulos de incidente, notas de coleta).
- **API**: `X-Lang: en` em qualquer chamada devolve mensagens e catálogos em inglês. Valores de dados (severidade `Crítica/Alta/Média/Baixa`, status, nomes de campo) **não** são traduzidos, então scripts funcionam nos dois idiomas.
- **Novo texto**: o texto em português é a chave do dicionário. Use `tr("Texto em português")` (interface: `web/src/i18n.ts`; servidor: `src/i18n.ts`) e acrescente a tradução em `shared/en.ts`. Valores entram como `{0}`, `{1}`: `tr("{0} eventos", [n])`. Texto sem tradução cai para o português, então nada some da tela.

## Uso local

Dá pra rodar o painel inteiro localmente, com **D1 e R2 locais** (simulados em disco pelo `wrangler dev`, isolados da sua conta) e, ainda assim, usando o **token real** da Cloudflare pra sincronizar zonas de verdade:

```bash
git pull
cp .dev.vars.example .dev.vars   # edite e cole o seu CF_API_TOKEN real
npm run db:init:local            # cria as tabelas no D1 local (só na primeira vez)
npx wrangler dev --infer-origin-from-routes=false
```

- **`npm run db:init:local`**: o D1 local nasce vazio. Sem este passo, a API responde 500 com `no such table`. O comando usa `--local` e não toca no D1 de produção. O `schema.sql` usa `IF NOT EXISTS`, então repetir é seguro.
- **`--infer-origin-from-routes=false`**: se o `wrangler.toml` tem `[[routes]]` ativo, o `wrangler dev` faz o Worker enxergar o host da rota em vez de `localhost`. O bypass do Access então não vale e o painel responde 403. A flag mantém a origem local.

O `.dev.vars` nunca é commitado (está no `.gitignore`). `DEV_BYPASS_ACCESS=true` só funciona em `localhost`/`127.0.0.1` — te loga automaticamente como `dev@localhost`, sem precisar configurar Cloudflare Access. Pra testar relatórios em PDF ou o grafo de ataque com rollup no R2, descomente o bloco `[[r2_buckets]]` no `wrangler.toml` antes de rodar.

**O que muda na Saúde da ingestão rodando local:**

- **D1 e R2 ficam isolados** (banco local, vazio, separado do de produção) — os percentuais de "cota diária" que o painel mostra passam a refletir só o uso local, sem relação com a cota real da sua conta.
- **O cron não dispara sozinho** no `wrangler dev` — pra testar a coleta periódica, rode com `npx wrangler dev --test-scheduled` e dispare manualmente com `curl "http://localhost:8787/__scheduled?cron=*/10+*+*+*+*"`. Sem isso, a aba Saúde vai mostrar "sem coletar há X horas" o tempo todo, o que é esperado.
- **A IA (binding `[ai]`, Workers AI) *não* é local** — mesmo em `wrangler dev`, as chamadas vão pro serviço de verdade da Cloudflare e consomem Neurons reais da sua conta (conta pro mesmo teto de 8000/dia). D1 e R2 ficam isolados; a IA, não.
- **O token puxa dados reais** — toda sincronização de zona (inclusive o backfill inicial) bate na API de verdade da Cloudflare, mesmo gravando no D1 local. Pra um teste mais leve, reduza `BACKFILL_HOURS`/`RETENTION_DAYS` no `.dev.vars` (ver `.dev.vars.example`).

Veja também [Ambiente de desenvolvimento com dados fictícios](docs/pt/desenvolvimento.md) pra testar sem token nenhum, com dados inventados.

## Segurança da edição

Com `ALLOW_WRITE="true"` o painel altera WAF, DNS e TLS das zonas. Por isso a edição falha fechado:

- **Papéis**: `ANALYSTS` vazio com a edição ligada deixa **todos como leitores**. Liste e-mails explícitos (nunca `*` nem um `@dominio` amplo). Service tokens só escrevem se estiverem listados.
- **Ações de alto risco** (liberar IP, regra "ignorar", trocar o destino de um registro DNS, enfraquecer SSL/TLS ou o nível de segurança): o servidor exige **login no Access com menos de 15 min** (`RISKY_LOGIN_MINUTES`) e a **aprovação de outro analista** na aba *Configurações → Aprovações* (`RISKY_APPROVAL`; pedidos expiram em 24 h). Com um só analista em `ANALYSTS`, vale só o login recente. Liberação (allowlist) só aceita IP ou faixa, e "ignorar" exige condição de IP ou host.
- **Remover zona** só funciona se a API confirmar que o token perdeu o acesso a ela.
- **IA**: dados do tráfego vão ao modelo como conteúdo não confiável, com query string, IPv6 e tokens mascarados; o teto diário de gasto é atômico.

Detalhes em [docs/pt/seguranca.md](docs/pt/seguranca.md) e [docs/pt/instalacao.md](docs/pt/instalacao.md).

## Documentação

| Assunto | Onde |
|---|---|
| Telas (capturas de cada módulo) | [docs/pt/telas.md](docs/pt/telas.md) |
| Instalação assistida, token, deploy, Access | [docs/pt/instalacao.md](docs/pt/instalacao.md) |
| Configurações do painel, alertas, relatórios em PDF | [docs/pt/configuracao.md](docs/pt/configuracao.md) |
| Detecção e resposta, equipe, inventário confiável, SIEM, kanban | [docs/pt/deteccao-resposta.md](docs/pt/deteccao-resposta.md) |
| API (uso por código) e edição na Cloudflare (regras de WAF, bloqueio do painel) | [docs/pt/api-e-edicao.md](docs/pt/api-e-edicao.md) |
| Segurança e observações importantes | [docs/pt/seguranca.md](docs/pt/seguranca.md) |
| Abas de análise e Incidentes (estilo Defender XDR) | [docs/pt/analise-e-incidentes.md](docs/pt/analise-e-incidentes.md) |
| Recursos avançados, logout, limites do plano free | [docs/pt/recursos-avancados.md](docs/pt/recursos-avancados.md) |
| Ambiente de desenvolvimento e estrutura do repositório | [docs/pt/desenvolvimento.md](docs/pt/desenvolvimento.md) |
| Navegação (linha do tempo, grafo de ataque, mapa-múndi) | [docs/navegacao-timeline-grafo-mapa.md](docs/navegacao-timeline-grafo-mapa.md) |
| Recursos da API Cloudflare usados pelo painel | [docs/recursos-api-cloudflare.md](docs/recursos-api-cloudflare.md) |
| Roadmap e evolução | [docs/roadmap-evolucao.md](docs/roadmap-evolucao.md) |

## Licença

[![Licença MIT](https://img.shields.io/badge/licença-MIT-f6821f.svg)](LICENSE)

Código aberto sob a licença MIT — veja [LICENSE](LICENSE).
