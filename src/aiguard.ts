// Trava e contador de gasto da IA. Por padrão o Workers AI nunca passa da franquia gratuita
// (10.000 Neurons por dia) e só deixa de limitar se AI_UNLIMITED=true for definido de propósito.
// Um provedor pago (Anthropic, OpenAI, Gemini — ver src/llm.ts) usa um teto separado em US$
// (AI_DAILY_USD_EXTERNAL), guardado numa tabela à parte para não misturar os dois orçamentos.

import type { Env } from "./env";
import { tr } from "./i18n";
import { notify, zoneLink } from "./alerts";
import { configuredProvider, DEFAULT_MODEL, EXTERNAL_RATES, type Provider } from "./llm";

// O uso de IA é da conta inteira, não de uma zona — mas o link do alerta precisa de alguma zona
// selecionada pra abrir o painel (a aba Saúde em si não depende de qual). Qualquer uma serve.
async function anyZoneLink(env: Env, tab: string): Promise<string | undefined> {
  const z = await env.DB.prepare("SELECT name FROM zones ORDER BY name LIMIT 1").first<{ name: string }>();
  return z ? zoneLink(z.name, tab) : undefined;
}

export const FREE_NEURONS_PER_DAY = 10_000;
const USD_PER_NEURON = 0.011 / 1000;

/** Neurons por milhão de tokens (entrada, saída), da página de preços do Workers AI. */
const RATES: Record<string, [number, number]> = {
  "@cf/meta/llama-3.2-1b-instruct": [2457, 18252],
  "@cf/meta/llama-3.2-3b-instruct": [4625, 30475],
  "@cf/meta/llama-3.1-8b-instruct-fp8-fast": [4119, 34868],
  "@cf/meta/llama-3.1-8b-instruct-awq": [11161, 24215],
  "@cf/meta/llama-3.1-8b-instruct-fp8": [13778, 26128],
  "@cf/meta/llama-3.1-8b-instruct": [25608, 75147],
  "@cf/ibm-granite/granite-4.0-h-micro": [1542, 10158],
};
const WORST: [number, number] = [130_000, 450_000]; // modelo Workers AI desconhecido: estimativa pessimista
const WORST_EXTERNAL: [number, number] = [10, 30]; // modelo externo desconhecido: US$/milhão de tokens, pessimista

export interface AiLimits {
  provider: Provider; neurons: number; calls: number; perUser: number; maxInputChars: number; maxOutputTokens: number;
  unlimited: boolean; model: string; usdCap: number;
}

const num = (v: string | undefined, d: number) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? n : d; };

export function aiLimits(env: Env): AiLimits {
  const unlimited = env.AI_UNLIMITED === "true";
  const provider = configuredProvider(env);
  return {
    provider,
    unlimited,
    // Teto padrão = 80% da franquia gratuita, para sobrar margem a outros usos da conta.
    neurons: unlimited ? Infinity : Math.min(num(env.AI_DAILY_NEURONS, 8000), FREE_NEURONS_PER_DAY),
    usdCap: unlimited ? Infinity : num(env.AI_DAILY_USD_EXTERNAL, 2),
    calls: unlimited ? Infinity : num(env.AI_DAILY_CALLS, 100),
    perUser: unlimited ? Infinity : num(env.AI_USER_DAILY_CALLS, 20),
    maxInputChars: num(env.AI_MAX_INPUT_CHARS, 4000),
    maxOutputTokens: num(env.AI_MAX_OUTPUT_TOKENS, 300),
    model: env.AI_MODEL || DEFAULT_MODEL[provider],
  };
}

const today = () => new Date().toISOString().slice(0, 10); // dia UTC: a franquia zera às 00:00 UTC
export const estimateNeurons = (model: string, inTok: number, outTok: number) => {
  const [i, o] = RATES[model] ?? WORST;
  return (inTok * i + outTok * o) / 1e6;
};
export const estimateUsd = (model: string, inTok: number, outTok: number) => {
  const [i, o] = EXTERNAL_RATES[model] ?? WORST_EXTERNAL;
  return (inTok * i + outTok * o) / 1e6;
};

export class AiBlocked extends Error { constructor(m: string) { super(m); } }

async function usageWorkersAi(env: Env, L: AiLimits, who?: string) {
  const day = today();
  const rows = (await env.DB.prepare("SELECT who, calls, neurons, blocked FROM ai_usage WHERE day = ? AND who IN ('*', ?)").bind(day, who || "").all<any>()).results;
  const tot = rows.find((r) => r.who === "*") ?? { calls: 0, neurons: 0, blocked: 0 };
  const me = rows.find((r) => r.who === who) ?? { calls: 0 };
  const over = Math.max(0, tot.neurons - FREE_NEURONS_PER_DAY);
  return {
    day, provider: L.provider, model: L.model, bound: !!env.AI, unlimited: L.unlimited,
    limits: { neurons: L.unlimited ? null : L.neurons, usd: null, calls: L.unlimited ? null : L.calls, perUser: L.unlimited ? null : L.perUser, freeNeurons: FREE_NEURONS_PER_DAY },
    used: { neurons: Math.round(tot.neurons), usd: null, calls: tot.calls, blocked: tot.blocked, myCalls: me.calls },
    estimatedUsd: +(over * USD_PER_NEURON).toFixed(4),
    knownModel: !!RATES[L.model],
  };
}

async function usageExternal(env: Env, L: AiLimits, who?: string) {
  const day = today();
  const rows = (await env.DB.prepare("SELECT who, calls, cost_usd, blocked FROM ai_usage_external WHERE day = ? AND provider = ? AND who IN ('*', ?)")
    .bind(day, L.provider, who || "").all<any>()).results;
  const tot = rows.find((r) => r.who === "*") ?? { calls: 0, cost_usd: 0, blocked: 0 };
  const me = rows.find((r) => r.who === who) ?? { calls: 0 };
  const key = (env as any)[({ anthropic: "ANTHROPIC_API_KEY", openai: "OPENAI_API_KEY", gemini: "GEMINI_API_KEY" } as Record<string, string>)[L.provider]];
  return {
    day, provider: L.provider, model: L.model, bound: !!key, unlimited: L.unlimited,
    limits: { neurons: null, usd: L.unlimited ? null : L.usdCap, calls: L.unlimited ? null : L.calls, perUser: L.unlimited ? null : L.perUser, freeNeurons: 0 },
    used: { neurons: 0, usd: +tot.cost_usd.toFixed(4), calls: tot.calls, blocked: tot.blocked, myCalls: me.calls },
    estimatedUsd: +tot.cost_usd.toFixed(4),
    knownModel: !!EXTERNAL_RATES[L.model],
  };
}

export async function aiUsage(env: Env, who?: string) {
  const L = aiLimits(env);
  return L.provider === "workers-ai" ? usageWorkersAi(env, L, who) : usageExternal(env, L, who);
}

/** Reserva o gasto estimado antes da chamada (atômico por UPSERT condicional). Lança AiBlocked ao estourar. */
export async function reserve(env: Env, who: string, inputChars: number) {
  const L = aiLimits(env), day = today();
  return L.provider === "workers-ai" ? reserveWorkersAi(env, L, day, who, inputChars) : reserveExternal(env, L, day, who, inputChars);
}

async function reserveWorkersAi(env: Env, L: AiLimits, day: string, who: string, inputChars: number) {
  const est = estimateNeurons(L.model, Math.ceil(inputChars / 2.5) + 150, L.maxOutputTokens);
  const u = await usageWorkersAi(env, L, who);
  const deny = async (why: string) => {
    await env.DB.prepare("INSERT INTO ai_usage (day,who,calls,neurons,blocked) VALUES (?,'*',0,0,1) ON CONFLICT(day,who) DO UPDATE SET blocked = blocked + 1").bind(day).run();
    throw new AiBlocked(why);
  };
  if (u.used.myCalls >= L.perUser) await deny(tr("Limite diário de resumos por usuário atingido ({0}).", [L.perUser]));
  if (u.used.calls >= L.calls) await deny(tr("Limite diário de chamadas de IA atingido ({0}).", [L.calls]));
  if ((u.used.neurons ?? 0) + est > L.neurons) await deny(tr("Limite diário de gasto da IA atingido ({0} de {1} Neurons). Zera às 00:00 UTC.", [u.used.neurons, Number.isFinite(L.neurons) ? L.neurons : "∞"]));
  // Reserva atômica: o UPSERT do total global só atualiza se ainda couber nos tetos (changes = 0 → estourou).
  const cap = (n: number) => (Number.isFinite(n) ? n : 1e15);
  const g = await env.DB.prepare(
    `INSERT INTO ai_usage (day,who,calls,neurons) VALUES (?,'*',1,?)
     ON CONFLICT(day,who) DO UPDATE SET calls = calls + 1, neurons = neurons + excluded.neurons
     WHERE calls < ? AND neurons + excluded.neurons <= ?`).bind(day, est, cap(L.calls), cap(L.neurons)).run();
  if (!g.meta.changes) await deny(tr("Limite diário de chamadas ou de gasto da IA atingido. Zera às 00:00 UTC."));
  await env.DB.prepare("INSERT INTO ai_usage (day,who,calls,neurons) VALUES (?,?,1,?) ON CONFLICT(day,who) DO UPDATE SET calls = calls + 1, neurons = neurons + excluded.neurons").bind(day, who, est).run();
  return { est, settle: async (actual: number | null) => {
    const real = actual ?? est, delta = real - est;
    await env.DB.batch(["*", who].map((w) => env.DB.prepare("UPDATE ai_usage SET neurons = MAX(0, neurons + ?) WHERE day = ? AND who = ?").bind(delta, day, w)));
    const after = (u.used.neurons ?? 0) + real;
    if (Number.isFinite(L.neurons) && after >= L.neurons * 0.8) {
      await notify(env, { type: "ingest", dedupe: `ai-80:${day}`, dedupeHours: 24, title: tr("Uso da IA em {0}% do limite diário", [Math.round(after / L.neurons * 100)]),
        lines: [[tr("Neurons hoje"), String(Math.round(after))], [tr("Limite"), String(L.neurons)], [tr("Modelo de IA"), L.model],
          [tr("Zera às"), "00:00 UTC"]],
        url: await anyZoneLink(env, "health"), linkLabel: tr("Ver saúde da ingestão") }).catch(() => {});
    }
  }, release: async () => {
    await env.DB.batch(["*", who].map((w) => env.DB.prepare("UPDATE ai_usage SET calls = MAX(0, calls - 1), neurons = MAX(0, neurons - ?) WHERE day = ? AND who = ?").bind(est, day, w)));
  } };
}

async function reserveExternal(env: Env, L: AiLimits, day: string, who: string, inputChars: number) {
  const est = estimateUsd(L.model, Math.ceil(inputChars / 2.5) + 150, L.maxOutputTokens);
  const u = await usageExternal(env, L, who);
  const deny = async (why: string) => {
    await env.DB.prepare("INSERT INTO ai_usage_external (day,who,provider,calls,cost_usd,blocked) VALUES (?,'*',?,0,0,1) ON CONFLICT(day,who,provider) DO UPDATE SET blocked = blocked + 1").bind(day, L.provider).run();
    throw new AiBlocked(why);
  };
  if (u.used.myCalls >= L.perUser) await deny(tr("Limite diário de resumos por usuário atingido ({0}).", [L.perUser]));
  if (u.used.calls >= L.calls) await deny(tr("Limite diário de chamadas de IA atingido ({0}).", [L.calls]));
  if ((u.used.usd ?? 0) + est > L.usdCap) await deny(tr("Limite diário de gasto da IA atingido (US$ {0} de US$ {1}). Zera às 00:00 UTC.", [(u.used.usd ?? 0).toFixed(2), Number.isFinite(L.usdCap) ? L.usdCap.toFixed(2) : "∞"]));
  const cap = (n: number) => (Number.isFinite(n) ? n : 1e15);
  const g = await env.DB.prepare(
    `INSERT INTO ai_usage_external (day,who,provider,calls,cost_usd) VALUES (?,'*',?,1,?)
     ON CONFLICT(day,who,provider) DO UPDATE SET calls = calls + 1, cost_usd = cost_usd + excluded.cost_usd
     WHERE calls < ? AND cost_usd + excluded.cost_usd <= ?`).bind(day, L.provider, est, cap(L.calls), cap(L.usdCap)).run();
  if (!g.meta.changes) await deny(tr("Limite diário de chamadas ou de gasto da IA atingido. Zera às 00:00 UTC."));
  await env.DB.prepare("INSERT INTO ai_usage_external (day,who,provider,calls,cost_usd) VALUES (?,?,?,1,?) ON CONFLICT(day,who,provider) DO UPDATE SET calls = calls + 1, cost_usd = cost_usd + excluded.cost_usd").bind(day, who, L.provider, est).run();
  return { est, settle: async (actual: number | null) => {
    const real = actual ?? est, delta = real - est;
    await env.DB.batch(["*", who].map((w) => env.DB.prepare("UPDATE ai_usage_external SET cost_usd = MAX(0, cost_usd + ?) WHERE day = ? AND who = ? AND provider = ?").bind(delta, day, w, L.provider)));
    const after = (u.used.usd ?? 0) + real;
    if (Number.isFinite(L.usdCap) && after >= L.usdCap * 0.8) {
      await notify(env, { type: "ingest", dedupe: `ai-80:${day}:${L.provider}`, dedupeHours: 24, title: tr("Uso da IA ({0}) em {1}% do limite diário", [L.provider, Math.round(after / L.usdCap * 100)]),
        lines: [[tr("US$ hoje"), after.toFixed(2)], [tr("Limite"), `US$ ${L.usdCap.toFixed(2)}`], [tr("Modelo de IA"), L.model],
          [tr("Zera às"), "00:00 UTC"]],
        url: await anyZoneLink(env, "health"), linkLabel: tr("Ver saúde da ingestão") }).catch(() => {});
    }
  }, release: async () => {
    await env.DB.batch(["*", who].map((w) => env.DB.prepare("UPDATE ai_usage_external SET calls = MAX(0, calls - 1), cost_usd = MAX(0, cost_usd - ?) WHERE day = ? AND who = ? AND provider = ?").bind(est, day, w, L.provider)));
  } };
}
