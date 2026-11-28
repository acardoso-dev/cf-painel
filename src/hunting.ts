// Motor de hunting: classifica cada evento de segurança com base nas listas do
// documento "Hunting - Cloudflare_CL" (caminhos sensíveis, payloads, user-agents de
// scanners) e mapeia para técnicas do MITRE ATT&CK.
//
// Semântica de casamento (equivalente ao `has_any` do KQL):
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
] as const;

/** Path traversal (variações codificadas). */
export const TRAVERSAL = [
  "../", "..\\", "..%2f", "..%252f", "..%5c", "..%255c", "%2e%2e%2f", "%252e%252e%252f", "....//", "..;/", "..%c0%af",
] as const;

/** Payloads de exploração na URI/query (T1190). */
export const PAYLOADS = [
  "union select", "union all select", "information_schema", "sleep(", "benchmark(", "load_file(", "into outfile",
  "' or '1'='1", "\" or \"1\"=\"1", " or 1=1", "<script", "javascript:", "onerror=", "onload=", "alert(",
  "${jndi:", "${::-j}", "${lower:j}", "cmd.exe", "powershell", "whoami", "wget ", "curl ", "/bin/bash", "/bin/sh",
  "cat /etc/passwd", "169.254.169.254", "metadata/instance", "<?php", "base64_decode(", "eval(", "system(",
  "file://", "gopher://", "php://", "data:text/html",
] as const;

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
const mTraversal = matcher(TRAVERSAL);
const mPayload = matcher(PAYLOADS);
const mScanner = matcher(SCANNER_UAS);
const mGeneric = matcher(GENERIC_CLIENT_UAS);
const mLogin = matcher(LOGIN_PATHS);

function safeDecode(s: string): string {
  try { return decodeURIComponent(s.replace(/\+/g, " ")); } catch { return s; }
}

// ---------------------------------------------------------------- classificação

export const FLAG = {
  TRAVERSAL: 1,
  SENSITIVE: 2,
  PAYLOAD: 4,
  SCANNER_UA: 8,
  LOGIN: 16,
  GENERIC_UA: 32,
} as const;

export interface Technique { id: string; name: string; tactic: string; description: string }

export const TECHNIQUES: Record<string, Technique> = {
  "T1190": { id: "T1190", name: "Exploit Public-Facing Application", tactic: "Initial Access", description: "Payloads de exploração (SQLi, XSS, RCE, Log4j, SSRF) e path traversal" },
  "T1595.003": { id: "T1595.003", name: "Wordlist Scanning", tactic: "Reconnaissance", description: "Sondagem de arquivos e caminhos sensíveis (.env, .git, backups, painéis)" },
  "T1595.002": { id: "T1595.002", name: "Vulnerability Scanning", tactic: "Reconnaissance", description: "Ferramentas de varredura identificadas pelo user-agent" },
  "T1110": { id: "T1110", name: "Brute Force", tactic: "Credential Access", description: "Tentativas repetidas em caminhos de login/autenticação" },
  "T1499": { id: "T1499", name: "Endpoint Denial of Service", tactic: "Impact", description: "Picos de requisições por IP acima do limite" },
};

export interface Classification { flags: number; techniques: string[]; matches: string[] }

/** Classifica um evento pela URI (path + query) e user-agent. */
export function classify(path: string | null | undefined, query: string | null | undefined, ua: string | null | undefined): Classification {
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
  hit(FLAG.PAYLOAD, mPayload(uri, tUri), "payload");
  hit(FLAG.SCANNER_UA, mScanner(uaL, tUa), "ua");
  if (!(flags & FLAG.SCANNER_UA)) hit(FLAG.GENERIC_UA, mGeneric(uaL, tUa), "client");
  hit(FLAG.LOGIN, mLogin((path || "").toLowerCase(), terms((path || "").toLowerCase())), "login");

  const techniques: string[] = [];
  if (flags & (FLAG.PAYLOAD | FLAG.TRAVERSAL)) techniques.push("T1190");
  if (flags & FLAG.SENSITIVE) techniques.push("T1595.003");
  if (flags & FLAG.SCANNER_UA) techniques.push("T1595.002");
  // T1110 (força bruta) e T1499 (volume) são decididos por agregação, não por evento isolado.
  return { flags, techniques, matches };
}

/** Categoria de ferramenta a partir do user-agent (para a tabela de scanners). */
export function uaTool(ua: string | null | undefined): string | null {
  const u = (ua || "").toLowerCase();
  if (!u) return "(vazio)";
  const t = terms(u);
  return mScanner(u, t) ?? mGeneric(u, t);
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
