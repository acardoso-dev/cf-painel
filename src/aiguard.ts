// Trava e contador de gasto do Workers AI. Por padrão o painel nunca passa da franquia gratuita
// (10.000 Neurons por dia) e só deixa de limitar se AI_UNLIMITED=true for definido de propósito.

import type { Env } from "./env";
import { tr } from "./i18n";
import { notify } from "./alerts";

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
const WORST: [number, number] = [130_000, 450_000]; // modelo desconhecido: estimativa pessimista

export interface AiLimits { neurons: number; calls: number; perUser: number; maxInputChars: number; maxOutputTokens: number; unlimited: boolean; model: string }

const num = (v: string | undefined, d: number) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? n : d; };

export function aiLimits(env: Env): AiLimits {
  const unlimited = env.AI_UNLIMITED === "true";
  return {
    unlimited,
    // Teto padrão = 80% da franquia gratuita, para sobrar margem a outros usos da conta.
    neurons: unlimited ? Infinity : Math.min(num(env.AI_DAILY_NEURONS, 8000), FREE_NEURONS_PER_DAY),
    calls: unlimited ? Infinity : num(env.AI_DAILY_CALLS, 100),
    perUser: unlimited ? Infinity : num(env.AI_USER_DAILY_CALLS, 20),
    maxInputChars: num(env.AI_MAX_INPUT_CHARS, 4000),
    maxOutputTokens: num(env.AI_MAX_OUTPUT_TOKENS, 300),
    model: env.AI_MODEL || "@cf/meta/llama-3.1-8b-instruct-fp8-fast",
  };
}

const today = () => new Date().toISOString().slice(0, 10); // dia UTC: a franquia zera às 00:00 UTC
export const estimateNeurons = (model: string, inTok: number, outTok: number) => {
  const [i, o] = RATES[model] ?? WORST;
  return (inTok * i + outTok * o) / 1e6;
};

export async function aiUsage(env: Env, who?: string) {
  const L = aiLimits(env), day = today();
  const rows = (await env.DB.prepare("SELECT who, calls, neurons, blocked FROM ai_usage WHERE day = ? AND who IN ('*', ?)").bind(day, who || "").all<any>()).results;
  const tot = rows.find((r) => r.who === "*") ?? { calls: 0, neurons: 0, blocked: 0 };
  const me = rows.find((r) => r.who === who) ?? { calls: 0 };
  const over = Math.max(0, tot.neurons - FREE_NEURONS_PER_DAY);
  return {
    day, model: L.model, bound: !!env.AI, unlimited: L.unlimited,
    limits: { neurons: L.unlimited ? null : L.neurons, calls: L.unlimited ? null : L.calls, perUser: L.unlimited ? null : L.perUser, freeNeurons: FREE_NEURONS_PER_DAY },
    used: { neurons: Math.round(tot.neurons), calls: tot.calls, blocked: tot.blocked, myCalls: me.calls },
    estimatedUsd: +(over * USD_PER_NEURON).toFixed(4),
    knownModel: !!RATES[L.model],
  };
}

export class AiBlocked extends Error { constructor(m: string) { super(m); } }

/** Reserva o gasto estimado antes da chamada (atômico por UPSERT condicional). Lança AiBlocked ao estourar. */
export async function reserve(env: Env, who: string, inputChars: number) {
  const L = aiLimits(env), day = today(), now = new Date().toISOString();
  const est = estimateNeurons(L.model, Math.ceil(inputChars / 2.5) + 150, L.maxOutputTokens);
  const u = await aiUsage(env, who);
  const deny = async (why: string) => {
    await env.DB.prepare("INSERT INTO ai_usage (day,who,calls,neurons,blocked) VALUES (?,'*',0,0,1) ON CONFLICT(day,who) DO UPDATE SET blocked = blocked + 1").bind(day).run();
    throw new AiBlocked(why);
  };
  if (u.used.myCalls >= L.perUser) await deny(tr("Limite diário de resumos por usuário atingido ({0}).", [L.perUser]));
  if (u.used.calls >= L.calls) await deny(tr("Limite diário de chamadas de IA atingido ({0}).", [L.calls]));
  if (u.used.neurons + est > L.neurons) await deny(tr("Limite diário de gasto da IA atingido ({0} de {1} Neurons). Zera às 00:00 UTC.", [u.used.neurons, Number.isFinite(L.neurons) ? L.neurons : "∞"]));
  const bump = (w: string) => env.DB.prepare("INSERT INTO ai_usage (day,who,calls,neurons) VALUES (?,?,1,?) ON CONFLICT(day,who) DO UPDATE SET calls = calls + 1, neurons = neurons + excluded.neurons").bind(day, w, est);
  await env.DB.batch([bump("*"), bump(who)]);
  return { est, settle: async (actual: number | null) => {
    const real = actual ?? est, delta = real - est;
    await env.DB.batch(["*", who].map((w) => env.DB.prepare("UPDATE ai_usage SET neurons = MAX(0, neurons + ?) WHERE day = ? AND who = ?").bind(delta, day, w)));
    const after = u.used.neurons + real;
    if (Number.isFinite(L.neurons) && after >= L.neurons * 0.8) {
      await notify(env, { type: "ingest", dedupe: `ai-80:${day}`, dedupeHours: 24, title: tr("Uso da IA em {0}% do limite diário", [Math.round(after / L.neurons * 100)]),
        lines: [[tr("Neurons hoje"), String(Math.round(after))], [tr("Limite"), String(L.neurons)], [tr("Modelo"), L.model]] }).catch(() => {});
    }
  }, release: async () => {
    await env.DB.batch(["*", who].map((w) => env.DB.prepare("UPDATE ai_usage SET calls = MAX(0, calls - 1), neurons = MAX(0, neurons - ?) WHERE day = ? AND who = ?").bind(est, day, w)));
  } };
}
