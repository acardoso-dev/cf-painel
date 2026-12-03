# Desenvolvimento

[← Voltar ao README.md](../../README.md)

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
