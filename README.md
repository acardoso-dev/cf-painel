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

## Idiomas

O painel é **multi-idioma: português (padrão) e inglês**, por escolha de cada usuário.

- **Troca**: botão **PT / EN** no rodapé do menu lateral. A escolha fica no navegador (`localStorage`, chave `panel.lang`) e a página recarrega no novo idioma. O padrão é português.
- **O que é traduzido**: toda a interface, datas e números (`pt-BR` / `en-US`), nomes de países (via `Intl`) e os textos gerados pelo servidor (erros, achados de postura, descrições das técnicas MITRE, consultas prontas do explorador, rótulos das configurações). A interface envia o cabeçalho `X-Lang` (`pt` ou `en`) e o Worker responde nesse idioma; o cache de respostas é separado por idioma.
- **Alertas e tarefas agendadas**: no cron não há usuário, então seguem uma configuração do painel: **Configurações do painel → Alertas → Idioma dos alertas**. Vale para Slack/Teams/e-mail e para os textos gerados pelo cron (títulos de incidente, notas de coleta).
- **API**: `X-Lang: en` em qualquer chamada devolve mensagens e catálogos em inglês. Valores de dados (severidade `Crítica/Alta/Média/Baixa`, status, nomes de campo) **não** são traduzidos, então scripts funcionam nos dois idiomas.
- **Novo texto**: o texto em português é a chave do dicionário. Use `tr("Texto em português")` (interface: `web/src/i18n.ts`; servidor: `src/i18n.ts`) e acrescente a tradução em `shared/en.ts`. Valores entram como `{0}`, `{1}`: `tr("{0} eventos", [n])`. Texto sem tradução cai para o português, então nada some da tela.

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
