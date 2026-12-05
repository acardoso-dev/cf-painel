# Instalação

[← Voltar ao README.md](../../README.md)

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
| `RISKY_APPROVAL` / `RISKY_LOGIN_MINUTES` | Ações de alto risco (liberar IP, regra "ignorar", destino DNS, SSL/TLS fraco) precisam da aprovação de outro analista (aba Aprovações) e de login no Access com menos de N minutos (padrão 15). Com um só analista em `ANALYSTS`, vale só o login recente |
| `ANALYSTS` | Quem pode alterar: e-mails, `@dominio.com` ou `group:<grupo do IdP>`, separados por vírgula. Vazio = todos são analistas só com `ALLOW_WRITE="false"`; com a edição ligada, vazio deixa todos como leitores (falha fechado). Use e-mails explícitos |
| `ZONE_ACL` | JSON com as zonas por usuário ou grupo, ex.: `{"group:soc":["*"],"ana@empresa.com":["exemplo.com"]}`. Vazio = todos veem todas. JSON inválido fecha tudo |
| `BACKFILL_HOURS` | Quanto buscar para trás na primeira coleta |
| `REPORT_UTC_OFFSET` | Fuso (horas em relação a UTC) dos relatórios PDF e do agendamento; padrão `-3` |
| `REPORT_RETENTION_DAYS` | Dias de guarda dos relatórios no R2 (padrão 365) |
| `CF_API_TOKEN` | **secret** (`wrangler secret put`) |

