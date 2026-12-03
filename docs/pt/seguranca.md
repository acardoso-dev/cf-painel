# Segurança

[← Voltar ao README.md](../../README.md)

- **Autenticação:** Cloudflare Access na frente e o Worker revalida o JWT (RS256, `aud`, `iss`, `exp`) em toda requisição, inclusive arquivos estáticos. Falha fechado sem `ACCESS_AUD`.
- **Papéis:** *analista* sincroniza, correlaciona, faz triagem e dá vereditos; *leitor* só consulta. O Worker recusa (403) o que o papel não permite, e a interface esconde esses botões.
- **Zonas por usuário:** `ZONE_ACL` limita zonas, incidentes, investigação de IP e o cache de respostas (a chave do cache inclui o perfil). Grupos vêm de `/cdn-cgi/access/get-identity`.
- **Ações manuais:** no máximo uma sincronização ou correlação manual a cada 5 min por usuário; a coleta automática não é afetada.
- **Erros:** respostas 5xx trazem só uma referência (ray id); o detalhe fica no log do Worker.
- **CSRF / navegador:** escrita exige `X-Requested-With: panel`; CSP restrita, `frame-ancestors 'none'`, nosniff, `no-referrer`.
- **Token:** somente leitura e limitado às zonas. Guarde só como secret `CF_API_TOKEN`; nunca em arquivo versionado.

## Observações importantes

- **Dados amostrados**: o dataset `firewallEventsAdaptive` (o mesmo da tela *Security Events*) pode ser amostrado em volumes altos. O campo `sample_interval` aparece no detalhe do evento. Para perícia com log 100% completo, a fonte continua sendo o Logpush/Sentinel.
- **Limites**: o Worker lê da API os limites da zona (`maxDuration`, `maxPageSize`, `notOlderThan`) e se ajusta a eles. Com muitos domínios ou muito volume, use o **Workers Paid**, porque o plano Free tem limites baixos de CPU e de subrequests.
- **Campos**: se algum campo estendido do GraphQL (host, método, status, ruleset) não existir para o seu plano, a coleta cai automaticamente para o conjunto básico e registra um aviso no log.
- **Desenvolvimento local**: copie `.dev.vars.example` para `.dev.vars`. O bypass do Access só funciona em `localhost`.
- **Logs**: `npx wrangler tail` ou Workers → Observability.

