#!/usr/bin/env bash
# Instalação assistida do Painel Cloudflare (Workers + D1 + Access + R2 opcional).
# Um comando, mas nada acontece sem a sua confirmação: cada passo mostra o que vai fazer e espera um "s".
#
#   ./scripts/setup.sh              # assistente completo
#   ./scripts/setup.sh --dry-run    # só mostra o que faria (não altera nada)
#   SETUP_LANG=en ./scripts/setup.sh   # English
#
# É seguro repetir: cada passo detecta o que já está feito e pula. O wrangler.toml é salvo em
# wrangler.toml.bak-<data> antes de qualquer alteração e você vê o diff antes de aprovar.

set -uo pipefail
cd "$(dirname "$0")/.."

DRY=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Opção desconhecida: $a (use --help)"; exit 2 ;;
  esac
done

LANG_UI="${SETUP_LANG:-pt}"
WRANGLER="${WRANGLER:-npx wrangler}"
TOML="wrangler.toml"
DB_NAME="cf-waf-panel"
BUCKET="waf-reports-artifacts"

# t "português" "english"
t() { if [ "$LANG_UI" = "en" ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }

if [ -t 1 ]; then B=$'\033[1m'; G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; D=$'\033[2m'; Z=$'\033[0m'; else B=""; G=""; Y=""; R=""; D=""; Z=""; fi
step()  { printf '\n%s== %s%s\n' "$B" "$*" "$Z"; }
ok()    { printf '%s✔%s %s\n' "$G" "$Z" "$*"; }
warn()  { printf '%s!%s %s\n' "$Y" "$Z" "$*"; }
fail()  { printf '%s✖ %s%s\n' "$R" "$*" "$Z" >&2; exit 1; }
info()  { printf '%s%s%s\n' "$D" "$*" "$Z"; }

# ask_yn "pergunta" [padrão s|n] → 0 = sim
ask_yn() {
  local q="$1" def="${2:-n}" hint ans
  if [ "$LANG_UI" = "en" ]; then [ "$def" = "s" ] && hint="[Y/n]" || hint="[y/N]"; else [ "$def" = "s" ] && hint="[S/n]" || hint="[s/N]"; fi
  while true; do
    printf '%s %s ' "$q" "$hint"
    IFS= read -r ans || fail "$(t 'Entrada encerrada.' 'Input closed.')"
    ans="$(printf '%s' "$ans" | tr '[:upper:]' '[:lower:]')"
    [ -z "$ans" ] && ans="$def"
    case "$ans" in
      s|sim|y|yes) return 0 ;;
      n|nao|não|no) return 1 ;;
      *) echo "$(t 'Responda s ou n.' 'Answer y or n.')" ;;
    esac
  done
}

# ask_text "pergunta" "regex" "mensagem de erro" [valor atual] → valor em $REPLY_TEXT
ask_text() {
  local q="$1" re="$2" err="$3" cur="${4:-}" v
  while true; do
    if [ -n "$cur" ]; then printf '%s [%s] ' "$q" "$cur"; else printf '%s ' "$q"; fi
    IFS= read -r v || fail "$(t 'Entrada encerrada.' 'Input closed.')"
    [ -z "$v" ] && v="$cur"
    if [[ "$v" =~ $re ]]; then REPLY_TEXT="$v"; return 0; fi
    warn "$err"
  done
}

# run_cmd "descrição" comando... → mostra, pede confirmação e executa
run_cmd() {
  local desc="$1"; shift
  echo "  $(t 'Comando' 'Command'): ${B}$*${Z}"
  if [ "$DRY" = 1 ]; then info "  ($(t 'simulação: não executado' 'dry run: not executed'))"; return 0; fi
  ask_yn "  $desc — $(t 'executar?' 'run it?')" s || { warn "$(t 'Pulado.' 'Skipped.')"; return 2; }
  "$@"
}

# ---------------------------------------------------------------- edição do wrangler.toml (com diff e backup)

edit_toml() { # edit_toml "descrição" 'js que altera a variável s' ; usa node para não depender de sed/perl
  local desc="$1" js="$2" tmp
  tmp="$(mktemp)"
  TOML_IN="$TOML" TOML_OUT="$tmp" node -e "
    const fs=require('fs'); let s=fs.readFileSync(process.env.TOML_IN,'utf8');
    $js
    fs.writeFileSync(process.env.TOML_OUT,s);" || { rm -f "$tmp"; fail "$(t 'Falha ao preparar a alteração do wrangler.toml.' 'Failed to prepare the wrangler.toml change.')"; }
  if cmp -s "$TOML" "$tmp"; then rm -f "$tmp"; info "  $(t 'wrangler.toml já está assim.' 'wrangler.toml is already set.')"; return 0; fi
  echo "  $desc"; diff -u "$TOML" "$tmp" | sed 's/^/    /' | tail -n +3
  if [ "$DRY" = 1 ]; then rm -f "$tmp"; info "  ($(t 'simulação: não gravado' 'dry run: not written'))"; return 0; fi
  if ask_yn "  $(t 'Gravar no wrangler.toml?' 'Write to wrangler.toml?')" s; then
    cp "$TOML" "$TOML.bak-$(date +%Y%m%d-%H%M%S)"; cp "$tmp" "$TOML"; rm -f "$tmp"; ok "$(t 'wrangler.toml atualizado (cópia .bak criada).' 'wrangler.toml updated (.bak copy created).')"
  else rm -f "$tmp"; warn "$(t 'Não gravado.' 'Not written.')"; return 1; fi
}

has() { grep -Eq "$1" "$TOML"; }

# ---------------------------------------------------------------- início

printf '%s%s%s\n' "$B" "$(t 'Painel Cloudflare — instalação assistida' 'Cloudflare Panel — guided setup')" "$Z"
echo "$(t 'Cada passo explica o que faz e só segue com a sua confirmação.' 'Each step explains what it does and only continues with your confirmation.')"
[ "$DRY" = 1 ] && warn "$(t 'MODO SIMULAÇÃO: nada será executado nem gravado.' 'DRY RUN: nothing will be executed or written.')"
[ -f "$TOML" ] || fail "$(t 'wrangler.toml não encontrado. Rode o script na raiz do projeto.' 'wrangler.toml not found. Run the script from the project root.')"

# 1. Requisitos
step "1/9 $(t 'Requisitos' 'Requirements')"
command -v node >/dev/null || fail "$(t 'Node.js não encontrado. Instale a versão 20 ou mais nova (https://nodejs.org).' 'Node.js not found. Install version 20 or newer (https://nodejs.org).')"
NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
[ "$NODE_MAJOR" -ge 20 ] || fail "$(t "Node.js $NODE_MAJOR é antigo. Use a versão 20 ou mais nova." "Node.js $NODE_MAJOR is too old. Use version 20 or newer.")"
command -v npm >/dev/null || fail "npm $(t 'não encontrado.' 'not found.')"
ok "Node.js $(node -v), npm $(npm -v)"

# 2. Dependências
step "2/9 $(t 'Dependências do projeto' 'Project dependencies')"
if [ -d node_modules ] && [ -e node_modules/.bin/wrangler ]; then ok "$(t 'node_modules já instalado.' 'node_modules already installed.')"
else run_cmd "$(t 'Instalar as dependências' 'Install dependencies')" npm install || true; fi

# 3. Login
step "3/9 $(t 'Login na Cloudflare' 'Cloudflare login')"
if [ "$DRY" = 1 ]; then info "  ($(t 'simulação: login não verificado' 'dry run: login not checked'))"
elif $WRANGLER whoami 2>&1 | grep -qi "not authenticated\|You are not logged in"; then
  warn "$(t 'Você não está logado no wrangler.' 'You are not logged in to wrangler.')"
  info "  $(t 'Entre com a SUA conta (a que vai hospedar o painel), não a dos administradores das zonas.' 'Log in with YOUR account (the one that will host the panel), not the zone admins'"'"' account.')"
  run_cmd "$(t 'Abrir o login no navegador' 'Open the browser login')" $WRANGLER login || fail "$(t 'Login necessário para continuar.' 'Login is required to continue.')"
else ok "$(t 'Já autenticado:' 'Already authenticated:') $($WRANGLER whoami 2>&1 | grep -Eio '[a-z0-9._%+-]+@[a-z0-9.-]+' | head -1)"; fi

# 4. Access + domínio
step "4/9 $(t 'Domínio e Cloudflare Access (obrigatório)' 'Domain and Cloudflare Access (required)')"
cat <<EOF
  $(t 'O painel NUNCA deve ficar exposto sem o Access. Antes de seguir, no painel da Cloudflare:' 'The panel must NEVER be exposed without Access. Before continuing, in the Cloudflare dashboard:')
    1. Zero Trust → Access → Applications → Add → Self-hosted
    2. $(t 'Hostname do painel, ex.: waf.seudominio.com (domínio de uma zona da SUA conta)' 'Panel hostname, e.g. waf.yourdomain.com (a domain on a zone in YOUR account)')
    3. $(t 'Política: só os e-mails/grupos que devem entrar' 'Policy: only the emails/groups that should get in')
    4. $(t 'Copie o "Application Audience (AUD) Tag" e o domínio do time (<time>.cloudflareaccess.com)' 'Copy the "Application Audience (AUD) Tag" and the team domain (<team>.cloudflareaccess.com)')
EOF
ask_yn "$(t 'Você já criou a aplicação do Access e tem o AUD e o domínio do time em mãos?' 'Have you created the Access application and have the AUD and team domain at hand?')" n \
  || { warn "$(t 'Crie a aplicação do Access e rode o script de novo (é seguro repetir).' 'Create the Access application and run the script again (it is safe to repeat).')"; exit 0; }

CUR_TEAM="$(grep -E '^ACCESS_TEAM_DOMAIN' "$TOML" | sed -E 's/.*"(.*)".*/\1/' | grep -v 'SEU-TIME' || true)"
CUR_AUD="$(grep -E '^ACCESS_AUD' "$TOML" | sed -E 's/.*"(.*)".*/\1/' | grep -v 'COLE_AQUI' || true)"
CUR_HOST="$(grep -E '^# ?pattern|^pattern' "$TOML" | head -1 | sed -E 's/.*"(.*)".*/\1/' | grep -v 'seudominio' || true)"
ask_text "$(t 'Domínio do time do Access (<time>.cloudflareaccess.com):' 'Access team domain (<team>.cloudflareaccess.com):')" '^[a-z0-9-]+\.cloudflareaccess\.com$' "$(t 'Formato esperado: meutime.cloudflareaccess.com' 'Expected format: myteam.cloudflareaccess.com')" "$CUR_TEAM"; TEAM="$REPLY_TEXT"
ask_text "$(t 'AUD Tag da aplicação:' 'Application AUD Tag:')" '^[a-f0-9]{32,}$' "$(t 'O AUD é uma sequência hexadecimal longa (copie do Access).' 'The AUD is a long hexadecimal string (copy it from Access).')" "$CUR_AUD"; AUD="$REPLY_TEXT"
ask_text "$(t 'Hostname do painel (ex.: waf.seudominio.com):' 'Panel hostname (e.g. waf.yourdomain.com):')" '^([a-z0-9-]+\.)+[a-z]{2,}$' "$(t 'Informe só o hostname, sem https://.' 'Enter the hostname only, without https://.')" "$CUR_HOST"; HOST="$REPLY_TEXT"

edit_toml "$(t 'Gravar Access e domínio personalizado:' 'Write Access and custom domain:')" "
  s=s.replace(/^ACCESS_TEAM_DOMAIN = \".*\"/m,'ACCESS_TEAM_DOMAIN = \"$TEAM\"');
  s=s.replace(/^ACCESS_AUD = \".*\"/m,'ACCESS_AUD = \"$AUD\"');
  s=s.replace(/^# \[\[routes\]\]\n# pattern = \".*\"\n# custom_domain = true/m,'[[routes]]\npattern = \"$HOST\"\ncustom_domain = true');
  s=s.replace(/^(\[\[routes\]\]\npattern = )\".*\"/m,'\$1\"$HOST\"');" || warn "$(t 'Sem gravar, os próximos passos podem falhar.' 'Without writing, the next steps may fail.')"

# 5. D1
step "5/9 $(t 'Banco de dados D1' 'D1 database')"
if has 'database_id = "[0-9a-f]{8}-'; then ok "$(t 'database_id já configurado no wrangler.toml.' 'database_id already set in wrangler.toml.')"
else
  info "  $(t 'Cria o banco "'"$DB_NAME"'" na sua conta e grava o database_id.' 'Creates the "'"$DB_NAME"'" database in your account and writes the database_id.')"
  if [ "$DRY" = 1 ]; then echo "  $(t 'Comando' 'Command'): ${B}$WRANGLER d1 create $DB_NAME${Z}"; info "  ($(t 'simulação' 'dry run'))"
  elif ask_yn "  $(t 'Criar o banco D1?' 'Create the D1 database?')" s; then
    OUT="$($WRANGLER d1 create "$DB_NAME" 2>&1)"; echo "$OUT" | sed 's/^/    /'
    DBID="$(printf '%s' "$OUT" | grep -Eo '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -1)"
    if [ -z "$DBID" ]; then warn "$(t 'Não achei o database_id na saída (o banco já existe?). Veja: wrangler d1 list' 'Could not find the database_id in the output (does it already exist?). See: wrangler d1 list')"
      ask_text "$(t 'Cole o database_id:' 'Paste the database_id:')" '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' "$(t 'Formato de UUID esperado.' 'UUID format expected.')"; DBID="$REPLY_TEXT"; fi
    edit_toml "$(t 'Gravar o database_id:' 'Write the database_id:')" "s=s.replace(/^database_id = \".*\"/m,'database_id = \"$DBID\"');" || true
  else warn "$(t 'Pulado: sem o banco o painel não funciona.' 'Skipped: the panel does not work without the database.')"; fi
fi

# 6. Esquema
step "6/9 $(t 'Tabelas do banco' 'Database tables')"
info "  $(t 'O schema.sql é idempotente (CREATE ... IF NOT EXISTS): pode rodar de novo sem perder dados.' 'schema.sql is idempotent (CREATE ... IF NOT EXISTS): safe to run again without losing data.')"
run_cmd "$(t 'Criar/atualizar as tabelas no D1 remoto' 'Create/update the tables on the remote D1')" npm run db:init || true

# 7. R2 e e-mail (opcionais)
step "7/9 $(t 'Opcionais: relatórios no R2 e e-mail' 'Optional: reports in R2 and email')"
if has '^\[\[r2_buckets\]\]'; then ok "$(t 'R2 já ligado no wrangler.toml.' 'R2 already enabled in wrangler.toml.')"
else
  info "  $(t 'R2 guarda os PDFs gerados (bucket PRIVADO, só o Worker lê) e habilita logo e lista de relatórios. Pode exigir meio de pagamento na conta.' 'R2 stores the generated PDFs (PRIVATE bucket, only the Worker reads it) and enables the logo and report list. It may require a payment method on the account.')"
  if ask_yn "$(t 'Ligar o armazenamento de relatórios no R2?' 'Enable report storage in R2?')" n; then
    run_cmd "$(t 'Criar o bucket privado' 'Create the private bucket')" $WRANGLER r2 bucket create "$BUCKET" || true
    edit_toml "$(t 'Ligar o binding REPORTS:' 'Enable the REPORTS binding:')" "s=s.replace(/^# \[\[r2_buckets\]\]\n# binding = \"REPORTS\"\n# bucket_name = \".*\"/m,'[[r2_buckets]]\nbinding = \"REPORTS\"\nbucket_name = \"$BUCKET\"');" || true
    run_cmd "$(t 'Criar a tabela de arquivos (report_files)' 'Create the files table (report_files)')" npm run db:init || true
  fi
fi
if has '^\[\[send_email\]\]'; then ok "$(t 'Binding de e-mail já ligado.' 'Email binding already enabled.')"
else
  info "  $(t 'Alertas e relatórios por e-mail usam o Cloudflare Email Service (domínio do remetente verificado; no plano Free só para endereços verificados).' 'Alerts and reports by email use Cloudflare Email Service (verified sender domain; on the Free plan only to verified addresses).')"
  if ask_yn "$(t 'Ligar o binding de e-mail?' 'Enable the email binding?')" n; then
    edit_toml "$(t 'Ligar o binding EMAIL:' 'Enable the EMAIL binding:')" "s=s.replace(/^# \[\[send_email\]\]\n# name = \"EMAIL\"/m,'[[send_email]]\nname = \"EMAIL\"');" || true
  fi
fi

# 8. Deploy
step "8/9 $(t 'Publicar o painel' 'Deploy the panel')"
warn "$(t 'Confirmação de segurança: o painel só deve ir ao ar com o Access protegendo o hostname.' 'Safety check: the panel must only go live with Access protecting the hostname.')"
if ask_yn "$(t "O hostname $HOST está coberto por uma aplicação do Access com política restrita?" "Is the hostname $HOST covered by an Access application with a restrictive policy?")" n; then
  run_cmd "$(t 'Compilar e publicar (npm run deploy)' 'Build and deploy (npm run deploy)')" npm run deploy || true
else warn "$(t 'Publicação adiada. Rode o script de novo quando o Access estiver pronto.' 'Deploy postponed. Run the script again when Access is ready.')"; fi

# 9. Token e verificação
step "9/9 $(t 'Token da API e verificação' 'API token and verification')"
cat <<EOF
  $(t 'O token de LEITURA vem dos administradores das zonas (veja o README, seção 1). Ele fica como secret criptografado, nunca no wrangler.toml.' 'The READ token comes from the zone admins (see README, section 1). It is kept as an encrypted secret, never in wrangler.toml.')
  $(t 'O comando abaixo pede o valor no terminal (a digitação não aparece); este script não vê nem guarda o token.' 'The command below asks for the value in the terminal (typing is hidden); this script never sees or stores the token.')
EOF
run_cmd "$(t 'Gravar o secret CF_API_TOKEN' 'Store the CF_API_TOKEN secret')" $WRANGLER secret put CF_API_TOKEN || true

if [ "$DRY" != 1 ] && command -v curl >/dev/null && ask_yn "$(t "Verificar se https://$HOST exige login do Access?" "Check that https://$HOST requires an Access login?")" s; then
  CODE="$(curl -s -o /dev/null -m 15 -w '%{http_code}' "https://$HOST/" 2>/dev/null)"; [ -n "$CODE" ] || CODE=000
  case "$CODE" in
    302|301|401|403) ok "$(t "https://$HOST respondeu $CODE sem login: o Access está barrando." "https://$HOST answered $CODE without a login: Access is blocking.")" ;;
    200) warn "$(t "ATENÇÃO: https://$HOST respondeu 200 sem login. Confira a aplicação do Access AGORA." "WARNING: https://$HOST answered 200 without a login. Check the Access application NOW.")" ;;
    000) warn "$(t 'Sem resposta (DNS ainda propagando?). Tente de novo em alguns minutos.' 'No response (DNS still propagating?). Try again in a few minutes.')" ;;
    *) warn "$(t "Resposta inesperada: $CODE" "Unexpected response: $CODE")" ;;
  esac
fi

printf '\n%s%s%s\n' "$B" "$(t 'Pronto. Próximos passos' 'Done. Next steps')" "$Z"
cat <<EOF
  1. $(t "Abra https://$HOST, entre pelo Access e clique em Sincronizar (primeira carga)." "Open https://$HOST, sign in through Access and click Sync (first load).")
  2. $(t 'Configurações do painel → Alertas, Acesso (ANALYSTS e ZONE_ACL) e, se ligou o R2, Aparência dos relatórios.' 'Panel settings → Alerts, Access (ANALYSTS and ZONE_ACL) and, if you enabled R2, Report appearance.')
  3. $(t 'Aba Relatórios: gere um PDF e, se quiser, ligue o envio semanal e mensal.' 'Reports tab: generate a PDF and, if you want, turn on the weekly and monthly delivery.')
  $(t 'Detalhes e limites do plano gratuito: README.md.' 'Details and free-plan limits: README.en.md.')
EOF
