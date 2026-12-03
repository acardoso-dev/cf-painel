# API e edição na Cloudflare

[← Voltar ao README.md](../../README.md)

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

