// Motor de hunting: classifica cada evento de segurança do WAF e o mapeia para técnicas do
// MITRE ATT&CK. Usa duas fontes de sinal:
//  1. Conteúdo da requisição (caminho, query, user-agent) contra listas de padrões.
//  2. Sinais calculados pelo próprio WAF da Cloudflare: WAF Attack Score (geral, SQLi, XSS, RCE),
//     Bot Score, detecção de credenciais vazadas, classe do IP (Tor, scanner, mau histórico) e o
//     produto que gerou o evento (rate limiting, proteção DDoS L7). O WAF enxerga o corpo da
//     requisição, então esses sinais pegam ataques que a URI sozinha não revela.
//
// Semântica de casamento das listas (equivalente ao `has_any` do KQL):
//  - padrão só com letras/números/_ → casa com um TERMO inteiro da URI/UA
//    (ex.: "script" casa "/script" mas não "javascript")
//  - padrão com pontuação → casa como substring (ex.: ".env", "../", "${jndi:")

// ---------------------------------------------------------------- listas

/** Arquivos e caminhos sensíveis / alvos de wordlists (T1595.003). */
export const SENSITIVE_PATHS = [
  // Arquivos sensíveis
  ".env", ".git/", ".git/config", ".svn/", ".hg/", ".ds_store", ".htaccess", ".htpasswd",
  "wp-config.php", "web.config", "config.php", "configuration.php", "settings.py", "appsettings.json",
  // Linux e Windows
  "/etc/passwd", "/etc/shadow", "/etc/group", "/proc/self/environ", "/proc/version",
  "/root/.ssh", "/.ssh/", "id_rsa", "win.ini", "boot.ini", "ntds.dit",
  // Tomcat / Java / Spring
  "manager/html", "host-manager", "jmx-console", "web-console", "admin-console",
  "actuator", "actuator/env", "actuator/heapdump", "actuator/prometheus",
  // Jenkins / Elastic / Kibana / Grafana / Prometheus
  "jenkins", "scripttext", "_cat/indices", "_cluster/health", "_mapping", "kibana",
  "api/saved_objects", "grafana", "prometheus",
  // Kubernetes / Docker
  "kubeconfig", ".kube/config", "api/v1/namespaces", "docker.sock", "docker-compose.yml", ".docker/config.json",
  // Cloud metadata
  "latest/meta-data", "iam/security-credentials", "metadata/identity", "computemetadata",
  "service-accounts/default/token",
  // WordPress / Drupal / Laravel / PHP
  "wp-admin", "wp-login.php", "xmlrpc.php", "wp-content/uploads", "changelog.txt",
  "laravel.log", "_ignition", "_debugbar", "vendor/phpunit", "eval-stdin.php", "phpinfo",
  // ColdFusion / Exchange / VPN / equipamentos
  "cfide", "owa/", "ecp/", "autodiscover", "remote/login", "vpn/index.html", "cgi-bin", "hnap1", "dana-na",
  // Bancos de dados
  "phpmyadmin", "adminer",
  // Exposição de backups
  "backup.zip", "site.zip", "database.sql", "dump.sql", ".sql.gz", ".sql", ".tar.gz", ".bak", ".old", ".swp",
  // CVEs de exploração em massa 2023–2025 (F5, SharePoint, Confluence, MOVEit, GoAnywhere, CrushFTP, GeoServer, Docker/K8s)
  "tmui/login.jsp", "autodiscover.json", "_layouts/15/toolpane.aspx", "_layouts/15/spinstall0.aspx",
  "setupadministrator.action", "createrssfeed.action", "moveitisapi", "guestaccess.aspx", "human.aspx",
  "goanywhere", "lic_response.xml", "crushftp", "webinterface/function", "geoserver/web", "geoserver/wms",
  "containers/json", "images/json",
] as const;

/** Arquivos que guardam credenciais e segredos (T1552.001). */
export const SECRET_FILES = [
  ".env", ".git/config", ".htpasswd", "wp-config.php", "appsettings.json", "/etc/shadow", "/etc/passwd",
  "id_rsa", "/.ssh/", ".aws/credentials", "kubeconfig", ".kube/config", ".docker/config.json",
  "secrets.yml", "secrets.json", "database.yml", ".npmrc", ".pypirc", ".netrc", "ntds.dit",
  "service-accounts/default/token", "iam/security-credentials", "credentials.json", "config.json",
] as const;

/** Acesso à API de metadados de instâncias na nuvem, normalmente via SSRF (T1552.005). */
export const CLOUD_META = [
  "169.254.169.254", "latest/meta-data", "metadata/instance", "metadata/identity", "computemetadata",
  "metadata.google.internal", "100.100.100.200", "iam/security-credentials", "fd00:ec2",
] as const;

/** Web shells e backdoors conhecidos (T1505.003). */
export const WEBSHELLS = [
  "c99.php", "r57.php", "wso.php", "b374k.php", "alfa.php", "shell.php", "cmd.php", "eval-stdin.php",
  "filemanager.php", "uploader.php", "indoxploit", "webshell", "backdoor", "chopper", "cmd=", "exec=", "0x.php",
] as const;

/** Portais de acesso remoto: VPN, webmail, gateways (T1133). */
export const REMOTE_SERVICES = [
  "remote/logincheck", "remote/login", "remote/fgt_lang", "global-protect", "sslvpn", "dana-na", "vpn/index.html",
  "vpns/", "owa/auth", "owa/", "/ecp/", "autodiscover", "logon/logonpoint", "citrix/", "rdweb", "anyconnect",
  "+cscoe+", "portal/webclient",
] as const;

/** Arquivos que revelam software e versão (T1592.002). */
export const FINGERPRINTS = [
  "readme.html", "license.txt", "changelog.txt", "wp-json/wp/v2/users", "server-status", "server-info",
  "wp-links-opml.php", "package.json", "composer.json", "composer.lock", "yarn.lock", "pom.xml", "swagger",
  "swagger.json", "openapi.json", "api-docs", "graphiql", "/graphql", "wp-includes/version.php", "?author=",
] as const;

/** Path traversal (variações codificadas). */
export const TRAVERSAL = [
  "../", "..\\", "..%2f", "..%252f", "..%5c", "..%255c", "%2e%2e%2f", "%252e%252e%252f", "....//", "..;/", "..%c0%af",
] as const;

/** Exploração de aplicações: SQLi, Log4Shell, SSRF, SSTI, XXE, desserialização, RFI (T1190). */
export const PAYLOADS = [
  // SQL injection
  "union select", "union all select", "information_schema", "sleep(", "benchmark(", "load_file(", "into outfile",
  "' or '1'='1", "\" or \"1\"=\"1", " or 1=1", "waitfor delay", "extractvalue(", "updatexml(", "pg_sleep(", "xp_cmdshell",
  // Log4Shell e expressões injetáveis
  "${jndi:", "${::-j}", "${lower:j}", "${env:", "${sys:",
  // SSRF / inclusão de arquivos e protocolos
  "file://", "gopher://", "php://", "data:text/html", "dict://", "expect://", "phar://",
  // SSTI, XXE, desserialização, frameworks
  "{{7*7}}", "${7*7}", "<!entity", "ro0ab", "aced0005", "ysoserial", "java.lang.runtime", "class.module.classloader",
  "spring.cloud.function.routing-expression", "%{(#", "ognl", "() { :;};",
  // Código PHP
  "<?php", "base64_decode(", "eval(", "assert(",
] as const;

/** Execução de comandos (T1059). */
export const COMMANDS = [
  "cmd.exe", "powershell", "whoami", "/bin/bash", "/bin/sh", "cat /etc/passwd", "system(", "exec(", "passthru(",
  "shell_exec(", "popen(", "proc_open(", "base64 -d", "nc -e", "/dev/tcp/", "$(id)", "`id`", "|id", "uname -a",
  "ifconfig", "net user", "certutil", "bitsadmin", "mshta", "rundll32",
] as const;

/** Scripts injetados no navegador (T1059.007). */
export const XSS = [
  "<script", "javascript:", "onerror=", "onload=", "alert(", "<svg", "<img src", "onmouseover=", "onfocus=",
  "document.cookie", "<iframe", "srcdoc=", "fromcharcode",
] as const;

/** Download de ferramentas ou carga externa (T1105). */
export const DOWNLOADS = [
  "wget ", "curl ", "ldap://", "ldaps://", "rmi://", "dns://", "tftp", "invoke-webrequest", "downloadstring", "certutil -urlcache",
  "bitsadmin /transfer",
] as const;

/** Ofuscação e dupla codificação para fugir de filtros (T1027). */
export const OBFUSCATION = [
  "%252e", "%252f", "%255c", "%c0%af", "%c0%ae", "%u002e", "%u2215", "%00", "/**/", "char(", "string.fromcharcode",
] as const;
const BASE64_BLOB = /[a-z0-9+/]{90,}={0,2}/;

/** User-agents de ferramentas de varredura / clientes automatizados (T1595.002). */
export const SCANNER_UAS = [
  "nuclei", "sqlmap", "nikto", "dirbuster", "dirb", "gobuster", "feroxbuster", "ffuf", "masscan", "zgrab",
  "openvas", "nessus", "acunetix", "netsparker", "w3af", "metasploit", "wpscan", "joomscan", "whatweb",
  "httpx", "naabu", "katana", "burp", "zap", "nmap", "scanner", "audit",
] as const;

/** Clientes HTTP genéricos (não necessariamente maliciosos, mas automatizados). */
export const GENERIC_CLIENT_UAS = [
  "curl", "wget", "python-requests", "python-urllib", "go-http-client", "java", "okhttp", "libwww-perl",
  "axios", "node-fetch", "aiohttp", "httpclient", "powershell", "headlesschrome", "phantomjs", "scrapy",
] as const;

/** Caminhos de autenticação (T1110 — força bruta / credential stuffing). */
export const LOGIN_PATHS = [
  "login", "signin", "sign-in", "logon", "auth", "authenticate", "oauth", "token", "wp-login.php", "xmlrpc.php",
  "session", "sso", "saml", "password", "senha", "entrar",
] as const;

/** Domínios de callback OAST, usados para provar SSRF/RCE "cego" (sem resposta direta) (T1190). */
export const OAST_DOMAINS = [
  "burpcollaborator.net", "oastify.com", "interact.sh", "interactsh.com", "dnslog.cn", "ceye.io",
  "webhook.site", "canarytokens.com", "canarytokens.net", "requestbin.net", "pipedream.net",
  "beeceptor.com", "bxss.me", "xss.ht", "postman-echo.com/get",
] as const;

/** NoSQL injection e prototype pollution (T1190). */
export const NOSQLI_PATTERNS = [
  "$ne", "$gt", "$lt", "$gte", "$lte", "$regex", "$where", "$or[", "$and[", "$exists",
  "__proto__", "constructor.prototype", "constructor[prototype]",
] as const;

/** CRLF / injeção de cabeçalho HTTP (T1190). */
export const CRLF_PATTERNS = ["%0d%0a", "%0d%0d%0a", "%0aset-cookie", "%0alocation:", "\\r\\n"] as const;

/** Parâmetros clássicos de open redirect (sinal mais fraco — frequente em phishing/exfiltração). */
export const OPEN_REDIRECT_PARAMS = [
  "?redirect=http", "?redirect=//", "?redirecturl=http", "?url=http", "?next=http", "?return=http",
  "?returnurl=http", "?dest=http", "?destination=http", "?continue=http",
] as const;

/**
 * User-agents de frameworks de pentest automatizado por IA (ex.: HexStrike, CyberStrikeAI, RedAmon).
 * Literais exclusivos de cada framework — validados contra ~9,9M de requisições reais e 142 mil
 * transações reais de ataque de WAF, com zero falsos positivos (conjunto "T1/deployable" de
 * github.com/Raven-Gt/ai-agent-attack-signatures, MIT). Não inclui o subconjunto AGPL do projeto.
 */
export const AI_AGENT_UAS = [
  "cyberstrikeai-webshell", "cybermes/2.1 (recon crawler)", "cybermes/2.1 (security assessment)",
  "cybermes/3.2 (api fuzzer)", "cybermes/3.2 (subdomain recon)", "cybermes-aigateway-auditor",
  "cybermes-examauditor", "decepticon/1.0", "neurosploit-webshell", "zen-ai-pentest/1.0",
  "zen-ai-pentest-scanner", "zen-security-test/1.0", "zenai-exploitvalidator", "pensar-apex",
  "guardian-cli/4 (security testing", "hexstrike-browseragent", "hexstrike-http-framework",
  "pentest-ai/authscan", "pentestcopilot", "pentestcode", "raptor security scanner",
  "redamon-jsrecon", "redamon/1.0", "redamon/4.7", "redamon-aisurfacerecon", "redamon-cachepoison",
  "redamon-tradecraft",
] as const;

/** Caminhos de sondagem exclusivos desses mesmos frameworks (verificação de baseline 404). */
export const AI_AGENT_PATHS = [
  "zzz-nonsense-", "nrsplt_baseline_404_check_9x7", "does-not-exist-raptor",
] as const;

/** SSTI genérico: expressão de template com referência a objetos internos (não só o PoC `{{7*7}}`). */
const RX_SSTI = /\{\{[^}]*(?:class|self|config|request|lipsum|cycler|joiner|namespace|__)[^}]*\}\}|\$\{[^}]*(?:t\(|getruntime|exec|class)[^}]*\}|<%=.*%>/i;

/** Web shell "estrutural": script em pasta de upload, ou extensão dupla (ex.: foto.jpg.php). */
const RX_WEBSHELL_STRUCT =
  /\/(?:uploads?|images?|img|media|assets|files|attachments?|tmp|cache)\/[^/?#]*\.(?:php\d?|phtml|jsp|jspx|asp|aspx|ashx|asmx|cfm)(?:[?#.]|$)/i;
const RX_DOUBLE_EXT = /\.(?:jpg|jpeg|png|gif|pdf|txt|docx?|xlsx?|zip|csv)\.(?:php\d?|phtml|jsp|jspx|asp|aspx|ashx)(?:[?#.]|$)/i;

// ---------------------------------------------------------------- casamento

const WORD = /^[a-z0-9_]+$/;

function terms(s: string): Set<string> {
  return new Set(s.split(/[^a-z0-9_]+/).filter(Boolean));
}

function matcher(patterns: readonly string[]) {
  const words = patterns.filter((p) => WORD.test(p));
  const subs = patterns.filter((p) => !WORD.test(p));
  return (text: string, t: Set<string>): string | null => {
    for (const w of words) if (t.has(w)) return w;
    for (const s of subs) if (text.includes(s)) return s;
    return null;
  };
}

const mSensitive = matcher(SENSITIVE_PATHS);
const mSecret = matcher(SECRET_FILES);
const mCloud = matcher(CLOUD_META);
const mShell = matcher(WEBSHELLS);
const mRemote = matcher(REMOTE_SERVICES);
const mFinger = matcher(FINGERPRINTS);
const mTraversal = matcher(TRAVERSAL);
const mPayload = matcher(PAYLOADS);
const mCommand = matcher(COMMANDS);
const mXss = matcher(XSS);
const mDownload = matcher(DOWNLOADS);
const mObf = matcher(OBFUSCATION);
const mScanner = matcher(SCANNER_UAS);
const mGeneric = matcher(GENERIC_CLIENT_UAS);
const mLogin = matcher(LOGIN_PATHS);
const mOast = matcher(OAST_DOMAINS);
const mNosqli = matcher(NOSQLI_PATTERNS);
const mCrlf = matcher(CRLF_PATTERNS);
const mOpenRedirect = matcher(OPEN_REDIRECT_PARAMS);
const mAiAgentUa = matcher(AI_AGENT_UAS);
const mAiAgentPath = matcher(AI_AGENT_PATHS);

function safeDecode(s: string): string {
  try { return decodeURIComponent(s.replace(/\+/g, " ")); } catch { return s; }
}

// ---------------------------------------------------------------- classificação

/** Máscara de bits guardada em `security_events.hunt_flags`. Não reordenar: já existe em bancos em uso. */
export const FLAG = {
  TRAVERSAL: 1,
  SENSITIVE: 2,
  PAYLOAD: 4,
  SCANNER_UA: 8,
  LOGIN: 16,
  GENERIC_UA: 32,
  SECRETS: 64,
  CLOUD_META: 128,
  WEBSHELL: 256,
  REMOTE_SVC: 512,
  FINGERPRINT: 1024,
  CMD_EXEC: 2048,
  XSS: 4096,
  DOWNLOAD: 8192,
  OBFUSCATION: 16384,
  ATTACK_SCORE: 32768,
  LIKELY_ATTACK: 65536,
  BOT_LOW: 131072,
  LEAKED_CRED: 262144,
  TOR: 524288,
  RATE_LIMIT: 1048576,
  L7DDOS: 2097152,
  IP_SCAN: 4194304,
  BAD_HOST: 8388608,
  OAST: 16777216,
  NOSQLI: 33554432,
  CRLF: 67108864,
  OPEN_REDIRECT: 134217728,
  AI_AGENT: 268435456,
} as const;

/** Flags que indicam ameaça por si só (usadas no modo econômico e na triagem). */
export const THREAT_MASK =
  FLAG.TRAVERSAL | FLAG.SENSITIVE | FLAG.PAYLOAD | FLAG.SCANNER_UA | FLAG.SECRETS | FLAG.CLOUD_META | FLAG.WEBSHELL |
  FLAG.REMOTE_SVC | FLAG.FINGERPRINT | FLAG.CMD_EXEC | FLAG.XSS | FLAG.DOWNLOAD | FLAG.OBFUSCATION | FLAG.ATTACK_SCORE |
  FLAG.LEAKED_CRED | FLAG.TOR | FLAG.L7DDOS | FLAG.IP_SCAN | FLAG.OAST | FLAG.NOSQLI | FLAG.CRLF | FLAG.AI_AGENT;

export const TACTICS = [
  "Reconnaissance", "Initial Access", "Execution", "Persistence", "Defense Evasion", "Credential Access", "Collection", "Impact",
] as const;

export interface Technique {
  id: string; name: string; tactic: string; description: string;
  /** Como o painel detecta. */
  detect: string;
  /** Recurso do WAF/Cloudflare que alimenta a detecção. */
  feature: string;
}

export const TECHNIQUES: Record<string, Technique> = {
  // Reconnaissance
  "T1595.002": { id: "T1595.002", name: "Vulnerability Scanning", tactic: "Reconnaissance", description: "Ferramentas de varredura de vulnerabilidades",
    detect: "User-agent de scanner conhecido, ou IP classificado como scanner pela Cloudflare.", feature: "Classe do IP (scan) · user-agent" },
  "T1595.003": { id: "T1595.003", name: "Wordlist Scanning", tactic: "Reconnaissance", description: "Sondagem de arquivos e caminhos sensíveis (.env, .git, backups, painéis)",
    detect: "Caminho da requisição contra a lista de arquivos e painéis sensíveis.", feature: "Eventos do WAF (caminho)" },
  "T1595.001": { id: "T1595.001", name: "Scanning IP Blocks", tactic: "Reconnaissance", description: "Mesmo IP varrendo vários hosts/domínios com sinal de ataque",
    detect: "IP com sinal de ataque em 3 ou mais hosts no período.", feature: "Correlação multi-host" },
  "T1592.002": { id: "T1592.002", name: "Gather Victim Host Information: Software", tactic: "Reconnaissance", description: "Coleta de versão e tecnologia (readme, swagger, package.json, enumeração de usuários)",
    detect: "Caminhos que revelam software, versão ou documentação de API.", feature: "Eventos do WAF (caminho)" },
  // Initial Access
  "T1190": { id: "T1190", name: "Exploit Public-Facing Application", tactic: "Initial Access", description: "SQLi, RCE, Log4j, SSRF, SSTI, XXE, desserialização e path traversal",
    detect: "Payload na URI ou WAF Attack Score de 1 a 20 (ataque). O score vê também o corpo da requisição.", feature: "WAF Attack Score (geral e SQLi) · regras gerenciadas" },
  "T1133": { id: "T1133", name: "External Remote Services", tactic: "Initial Access", description: "Sondagem de VPN, webmail e gateways de acesso remoto",
    detect: "Caminhos de portais de VPN, OWA/Exchange, Citrix e similares.", feature: "Eventos do WAF (caminho)" },
  "T1078": { id: "T1078", name: "Valid Accounts", tactic: "Initial Access", description: "Login com credenciais que constam em vazamentos conhecidos",
    detect: "Resultado da checagem de credenciais vazadas diferente de limpo.", feature: "Leaked Credentials Detection" },
  // Execution
  "T1059": { id: "T1059", name: "Command and Scripting Interpreter", tactic: "Execution", description: "Injeção de comandos de sistema ou de script",
    detect: "Comandos de shell na URI ou WAF Attack Score de RCE de 1 a 20.", feature: "WAF Attack Score (RCE)" },
  "T1059.001": { id: "T1059.001", name: "PowerShell", tactic: "Execution", description: "Injeção de PowerShell", detect: "Termo powershell na URI.", feature: "Eventos do WAF (URI)" },
  "T1059.003": { id: "T1059.003", name: "Windows Command Shell", tactic: "Execution", description: "Injeção de cmd.exe e utilitários do Windows", detect: "cmd.exe, net user, certutil, bitsadmin, mshta ou rundll32 na URI.", feature: "Eventos do WAF (URI)" },
  "T1059.004": { id: "T1059.004", name: "Unix Shell", tactic: "Execution", description: "Injeção de bash/sh e comandos Unix", detect: "/bin/sh, /bin/bash, uname, ifconfig, nc -e ou /dev/tcp na URI.", feature: "Eventos do WAF (URI)" },
  "T1059.007": { id: "T1059.007", name: "JavaScript", tactic: "Execution", description: "XSS: script injetado para rodar no navegador da vítima",
    detect: "Tags e manipuladores de script na URI ou WAF Attack Score de XSS de 1 a 20.", feature: "WAF Attack Score (XSS)" },
  "T1105": { id: "T1105", name: "Ingress Tool Transfer", tactic: "Execution", description: "Download de ferramentas ou carga externa (wget, curl, LDAP/RMI de Log4Shell)",
    detect: "wget, curl, ldap://, rmi:// e similares na URI.", feature: "Eventos do WAF (URI)" },
  // Persistence
  "T1505.003": { id: "T1505.003", name: "Server Software Component: Web Shell", tactic: "Persistence", description: "Acesso a web shells e backdoors conhecidos",
    detect: "Nomes típicos de web shell (c99, r57, wso, shell.php) e parâmetros cmd=/exec=.", feature: "Eventos do WAF (caminho)" },
  // Defense Evasion
  "T1027": { id: "T1027", name: "Obfuscated Files or Information", tactic: "Defense Evasion", description: "Dupla codificação, bytes nulos e blobs base64 para fugir de filtros",
    detect: "%252e, %c0%af, %00, /**/ e blobs base64 longos na URI.", feature: "Eventos do WAF (URI)" },
  "T1090.003": { id: "T1090.003", name: "Multi-hop Proxy", tactic: "Defense Evasion", description: "Origem na rede Tor para ocultar o atacante",
    detect: "IP classificado como Tor pela Cloudflare (ou país T1).", feature: "Classe do IP (Tor)" },
  // Credential Access
  "T1110": { id: "T1110", name: "Brute Force", tactic: "Credential Access", description: "Tentativas repetidas em caminhos de login/autenticação",
    detect: "IP com muitos eventos em caminhos de autenticação no período.", feature: "Eventos do WAF · rate limiting" },
  "T1110.001": { id: "T1110.001", name: "Password Guessing", tactic: "Credential Access", description: "Tentativas repetidas contra um único host",
    detect: "Força bruta concentrada em um host.", feature: "Eventos do WAF · rate limiting" },
  "T1110.003": { id: "T1110.003", name: "Password Spraying", tactic: "Credential Access", description: "Mesmo IP tentando login em vários hosts",
    detect: "Força bruta do mesmo IP em 2 ou mais hosts.", feature: "Correlação multi-host" },
  "T1110.004": { id: "T1110.004", name: "Credential Stuffing", tactic: "Credential Access", description: "Login com pares usuário/senha de vazamentos",
    detect: "Login com credencial vazada detectada pela Cloudflare.", feature: "Leaked Credentials Detection" },
  "T1552.001": { id: "T1552.001", name: "Credentials In Files", tactic: "Credential Access", description: "Busca por arquivos com segredos (.env, wp-config, id_rsa, .aws)",
    detect: "Caminho de arquivo que guarda credenciais ou chaves.", feature: "Eventos do WAF (caminho)" },
  "T1552.005": { id: "T1552.005", name: "Cloud Instance Metadata API", tactic: "Credential Access", description: "SSRF para a API de metadados da nuvem (169.254.169.254)",
    detect: "Endereços e caminhos de metadados de instância na URI.", feature: "Eventos do WAF (URI)" },
  // Impact
  "T1499": { id: "T1499", name: "Endpoint Denial of Service", tactic: "Impact", description: "Picos de requisições por IP acima do limite",
    detect: "IP com volume acima do limite configurado em uma janela de tempo.", feature: "Eventos do WAF · rate limiting" },
  "T1499.002": { id: "T1499.002", name: "Service Exhaustion Flood", tactic: "Impact", description: "Inundação HTTP detectada pela proteção DDoS de camada 7",
    detect: "Eventos gerados pela proteção contra DDoS HTTP (L7).", feature: "HTTP DDoS Attack Protection" },
  // Não é um código oficial do MITRE ATT&CK — categoria própria do painel para identidade do ator.
  "AI-AGENT": { id: "AI-AGENT", name: "AI Pentest Agent Signature", tactic: "Reconnaissance",
    description: "User-agent ou caminho de sondagem exclusivo de um framework de pentest automatizado por IA (ex.: HexStrike, CyberStrikeAI, RedAmon)",
    detect: "Literal exclusivo do framework na string de user-agent, ou caminho de verificação de baseline que só esses frameworks enviam.",
    feature: "Eventos do WAF (user-agent e URI) — catálogo de assinaturas validado contra tráfego real (github.com/Raven-Gt/ai-agent-attack-signatures)" },
};

export interface Signals {
  source?: string | null;
  attack?: number | null; sqli?: number | null; xss?: number | null; rce?: number | null;
  bot?: number | null;
  leaked?: string | null;
  ipClass?: string | null;
  country?: string | null;
}

export interface Classification { flags: number; techniques: string[]; matches: string[] }

const inRange = (n: number | null | undefined, lo: number, hi: number) => typeof n === "number" && n >= lo && n <= hi;

/** Classifica um evento pela URI (path + query), user-agent e sinais do WAF. */
export function classify(
  path: string | null | undefined, query: string | null | undefined, ua: string | null | undefined, sig: Signals = {},
): Classification {
  const rawUri = `${path || ""}${query || ""}`.toLowerCase();
  const uri = `${rawUri} ${safeDecode(rawUri)}`;
  const uaL = (ua || "").toLowerCase();
  const tUri = terms(uri);
  const tUa = terms(uaL);

  let flags = 0;
  const matches: string[] = [];
  const hit = (flag: number, m: string | null, label: string) => {
    if (m) { flags |= flag; matches.push(`${label}:${m}`); }
  };
  hit(FLAG.TRAVERSAL, mTraversal(uri, tUri), "traversal");
  hit(FLAG.SENSITIVE, mSensitive(uri, tUri), "path");
  hit(FLAG.SECRETS, mSecret(uri, tUri), "segredo");
  hit(FLAG.CLOUD_META, mCloud(uri, tUri), "metadata");
  hit(FLAG.WEBSHELL, mShell(uri, tUri) ?? (RX_WEBSHELL_STRUCT.test(uri) || RX_DOUBLE_EXT.test(uri) ? "estrutural" : null), "webshell");
  hit(FLAG.REMOTE_SVC, mRemote(uri, tUri), "acesso-remoto");
  hit(FLAG.FINGERPRINT, mFinger(uri, tUri), "versao");
  hit(FLAG.PAYLOAD, mPayload(uri, tUri) ?? (RX_SSTI.test(uri) ? "ssti" : null), "payload");
  const cmd = mCommand(uri, tUri);
  hit(FLAG.CMD_EXEC, cmd, "comando");
  hit(FLAG.XSS, mXss(uri, tUri), "xss");
  hit(FLAG.DOWNLOAD, mDownload(uri, tUri), "download");
  hit(FLAG.OBFUSCATION, mObf(rawUri, terms(rawUri)) ?? (BASE64_BLOB.test(rawUri) ? "base64" : null), "ofuscacao");
  hit(FLAG.SCANNER_UA, mScanner(uaL, tUa), "ua");
  if (!(flags & FLAG.SCANNER_UA)) hit(FLAG.GENERIC_UA, mGeneric(uaL, tUa), "client");
  hit(FLAG.LOGIN, mLogin((path || "").toLowerCase(), terms((path || "").toLowerCase())), "login");
  hit(FLAG.OAST, mOast(uri, tUri), "oast");
  hit(FLAG.NOSQLI, mNosqli(uri, tUri), "nosqli");
  hit(FLAG.CRLF, mCrlf(rawUri, terms(rawUri)), "crlf");
  hit(FLAG.OPEN_REDIRECT, mOpenRedirect(uri, tUri), "redirect");
  hit(FLAG.AI_AGENT, mAiAgentUa(uaL, tUa) ?? mAiAgentPath(uri, tUri), "agente-ia");

  // Sinais do WAF. Pontuação de 1 a 99: quanto menor, mais provável o ataque (1–20 ataque, 21–50 provável).
  const wafNote: string[] = [];
  if (inRange(sig.attack, 1, 20)) { flags |= FLAG.ATTACK_SCORE; wafNote.push(`geral=${sig.attack}`); }
  else if (inRange(sig.attack, 21, 50)) flags |= FLAG.LIKELY_ATTACK;
  if (inRange(sig.sqli, 1, 20)) { flags |= FLAG.ATTACK_SCORE; wafNote.push(`sqli=${sig.sqli}`); }
  if (inRange(sig.xss, 1, 20)) { flags |= FLAG.ATTACK_SCORE | FLAG.XSS; wafNote.push(`xss=${sig.xss}`); }
  if (inRange(sig.rce, 1, 20)) { flags |= FLAG.ATTACK_SCORE | FLAG.CMD_EXEC; wafNote.push(`rce=${sig.rce}`); }
  if (wafNote.length) matches.push(`score:${wafNote.join("/")}`);
  if (inRange(sig.bot, 1, 29)) { flags |= FLAG.BOT_LOW; matches.push(`bot:${sig.bot}`); }
  const leaked = (sig.leaked || "").toLowerCase();
  if (leaked && leaked !== "clean" && leaked !== "unknown" && leaked !== "none") { flags |= FLAG.LEAKED_CRED; matches.push(`vazada:${leaked}`); }
  const cls = (sig.ipClass || "").toLowerCase();
  if (cls === "tor" || (sig.country || "").toUpperCase() === "T1") { flags |= FLAG.TOR; matches.push("ip:tor"); }
  if (cls === "scan") { flags |= FLAG.IP_SCAN; matches.push("ip:scan"); }
  if (cls === "badhost") flags |= FLAG.BAD_HOST;
  const src = (sig.source || "").toLowerCase();
  if (src.includes("ratelimit")) flags |= FLAG.RATE_LIMIT;
  if (src.includes("l7ddos")) { flags |= FLAG.L7DDOS; matches.push("produto:l7ddos"); }

  const t = new Set<string>();
  if (flags & (FLAG.PAYLOAD | FLAG.TRAVERSAL | FLAG.ATTACK_SCORE)) t.add("T1190");
  if (flags & FLAG.SENSITIVE) t.add("T1595.003");
  if (flags & FLAG.SECRETS) { t.add("T1552.001"); t.add("T1595.003"); }
  if (flags & FLAG.CLOUD_META) { t.add("T1552.005"); t.add("T1190"); }
  if (flags & FLAG.WEBSHELL) t.add("T1505.003");
  if (flags & FLAG.REMOTE_SVC) t.add("T1133");
  if (flags & FLAG.FINGERPRINT) t.add("T1592.002");
  if (flags & FLAG.CMD_EXEC) {
    t.add("T1059");
    const c = cmd || "";
    if (c.includes("powershell")) t.add("T1059.001");
    else if (/cmd\.exe|net user|certutil|bitsadmin|mshta|rundll32/.test(c)) t.add("T1059.003");
    else if (/\/bin\/|uname|ifconfig|nc -e|\/dev\/tcp|\$\(id\)|`id`|\|id/.test(c)) t.add("T1059.004");
  }
  if (flags & FLAG.XSS) t.add("T1059.007");
  if (flags & FLAG.DOWNLOAD) t.add("T1105");
  if (flags & FLAG.OBFUSCATION) t.add("T1027");
  if (flags & (FLAG.SCANNER_UA | FLAG.IP_SCAN)) t.add("T1595.002");
  if (flags & FLAG.TOR) t.add("T1090.003");
  if (flags & FLAG.LEAKED_CRED) { t.add("T1078"); t.add("T1110.004"); t.add("T1110"); }
  if (flags & FLAG.L7DDOS) t.add("T1499.002");
  if (flags & (FLAG.OAST | FLAG.NOSQLI | FLAG.CRLF)) t.add("T1190");
  if (flags & FLAG.AI_AGENT) t.add("AI-AGENT");
  // T1110.001/.003, T1499 e T1595.001 dependem de volume e de vários hosts: são decididos por agregação.
  return { flags, techniques: [...t], matches };
}

/** Categoria de ferramenta a partir do user-agent (para a tabela de scanners). */
export function uaTool(ua: string | null | undefined): string | null {
  const u = (ua || "").toLowerCase();
  if (!u) return "(vazio)";
  const t = terms(u);
  return mAiAgentUa(u, t) ?? mScanner(u, t) ?? mGeneric(u, t);
}

/** Ações consideradas mitigação (bloqueio ou desafio emitido). */
export const MITIGATION_ACTIONS = [
  "block", "drop", "connectionClose", "challenge", "jschallenge", "managed_challenge", "managedChallenge",
  "challengeFailed", "jschallengeFailed", "link_maze_injected",
];
export const BLOCK_ACTIONS = ["block", "drop", "connectionClose"];
export const CHALLENGE_ISSUED = ["challenge", "jschallenge", "managed_challenge", "managedChallenge"];
export const CHALLENGE_SOLVED = [
  "challengeSolved", "jschallengeSolved", "managedChallengeSolved", "managedChallengeInteractiveSolved",
  "managedChallengeNonInteractiveSolved",
];
export const CHALLENGE_FAILED = ["challengeFailed", "jschallengeFailed", "managedChallengeFailed"];
export const PASS_ACTIONS = ["skip", "allow", "bypass", "whitelist", "challengeBypassed", "jschallengeBypassed", "managedChallengeBypassed", "managedChallengeSkipped"];

export const sqlList = (arr: readonly string[]) => arr.map((a) => `'${a.replace(/'/g, "''")}'`).join(",");
