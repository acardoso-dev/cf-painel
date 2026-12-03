// Camada única de chamada a modelo de linguagem, com um provedor por vez (configurável em
// Configurações do painel → IA). "workers-ai" é o padrão (Cloudflare, dentro da franquia grátis);
// "anthropic", "openai" e "gemini" são provedores pagos, cada um com sua própria chave de API
// (secret, nunca gravada no D1) e sua própria tabela de preço — ver aiguard.ts para a trava de gasto.
//
// Todo provedor recebe e devolve o mesmo formato (mensagens system/user/assistant, texto de saída,
// tokens de entrada/saída), para que aiSummary/aiChat (src/detect.ts) não precisem saber qual é.

import type { Env } from "./env";
import { tr } from "./i18n";

export type Provider = "workers-ai" | "anthropic" | "openai" | "gemini";
export const PROVIDERS: Provider[] = ["workers-ai", "anthropic", "openai", "gemini"];

export interface ChatMessage { role: "system" | "user" | "assistant"; content: string }
export interface LlmResult { text: string; inTokens: number; outTokens: number }

/** Modelo padrão sugerido de cada provedor, usado quando AI_MODEL está vazio. */
export const DEFAULT_MODEL: Record<Provider, string> = {
  "workers-ai": "@cf/meta/llama-3.1-8b-instruct-fp8-fast",
  anthropic: "claude-haiku-4-5",
  openai: "gpt-4o-mini",
  gemini: "gemini-2.0-flash",
};

/** Qual secret cada provedor pago precisa; null = nenhum (Workers AI usa o binding [ai]). */
export const SECRET_OF: Record<Provider, keyof Env | null> = {
  "workers-ai": null,
  anthropic: "ANTHROPIC_API_KEY",
  openai: "OPENAI_API_KEY",
  gemini: "GEMINI_API_KEY",
};

export function configuredProvider(env: Env): Provider {
  const p = env.AI_PROVIDER as Provider | undefined;
  return p && PROVIDERS.includes(p) ? p : "workers-ai";
}

/** Erro reconhecível: chave ausente ou resposta de erro da API externa (status HTTP incluso). */
export class LlmError extends Error { constructor(m: string, public status?: number) { super(m); } }

async function callAnthropic(env: Env, model: string, messages: ChatMessage[], maxTokens: number): Promise<LlmResult> {
  const key = env.ANTHROPIC_API_KEY;
  if (!key) throw new LlmError(tr("Secret ANTHROPIC_API_KEY não configurado."));
  const system = messages.filter((m) => m.role === "system").map((m) => m.content).join("\n\n");
  const turns = messages.filter((m) => m.role !== "system").map((m) => ({ role: m.role, content: m.content }));
  const r = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: { "content-type": "application/json", "x-api-key": key, "anthropic-version": "2023-06-01" },
    body: JSON.stringify({ model, max_tokens: maxTokens, system: system || undefined, messages: turns }),
  });
  const body: any = await r.json().catch(() => ({}));
  if (!r.ok) throw new LlmError(body?.error?.message || `HTTP ${r.status}`, r.status);
  const text = (body.content ?? []).filter((c: any) => c.type === "text").map((c: any) => c.text).join("\n");
  return { text, inTokens: body.usage?.input_tokens ?? 0, outTokens: body.usage?.output_tokens ?? 0 };
}

async function callOpenAi(env: Env, model: string, messages: ChatMessage[], maxTokens: number): Promise<LlmResult> {
  const key = env.OPENAI_API_KEY;
  if (!key) throw new LlmError(tr("Secret OPENAI_API_KEY não configurado."));
  const r = await fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${key}` },
    body: JSON.stringify({ model, max_completion_tokens: maxTokens, messages }),
  });
  const body: any = await r.json().catch(() => ({}));
  if (!r.ok) throw new LlmError(body?.error?.message || `HTTP ${r.status}`, r.status);
  const text = body.choices?.[0]?.message?.content ?? "";
  return { text, inTokens: body.usage?.prompt_tokens ?? 0, outTokens: body.usage?.completion_tokens ?? 0 };
}

async function callGemini(env: Env, model: string, messages: ChatMessage[], maxTokens: number): Promise<LlmResult> {
  const key = env.GEMINI_API_KEY;
  if (!key) throw new LlmError(tr("Secret GEMINI_API_KEY não configurado."));
  const system = messages.filter((m) => m.role === "system").map((m) => m.content).join("\n\n");
  const contents = messages.filter((m) => m.role !== "system").map((m) => ({ role: m.role === "assistant" ? "model" : "user", parts: [{ text: m.content }] }));
  const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(key)}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ contents, systemInstruction: system ? { parts: [{ text: system }] } : undefined, generationConfig: { maxOutputTokens: maxTokens } }),
  });
  const body: any = await r.json().catch(() => ({}));
  if (!r.ok) throw new LlmError(body?.error?.message || `HTTP ${r.status}`, r.status);
  const text = (body.candidates?.[0]?.content?.parts ?? []).map((p: any) => p.text || "").join("\n");
  return { text, inTokens: body.usageMetadata?.promptTokenCount ?? 0, outTokens: body.usageMetadata?.candidatesTokenCount ?? 0 };
}

async function callWorkersAi(env: Env, model: string, messages: ChatMessage[], maxTokens: number): Promise<LlmResult> {
  if (!env.AI) throw new LlmError(tr("Binding [ai] (Workers AI) não configurado."));
  const r: any = await env.AI.run(model, { messages, max_tokens: maxTokens });
  const u = r?.usage;
  return { text: String(r?.response ?? r?.result ?? ""), inTokens: u?.prompt_tokens ?? 0, outTokens: u?.completion_tokens ?? 0 };
}

/** Ponto único de chamada. Lança LlmError (chave ausente, HTTP de erro) ou o erro de rede original. */
export async function callLlm(env: Env, provider: Provider, model: string, messages: ChatMessage[], maxTokens: number): Promise<LlmResult> {
  switch (provider) {
    case "anthropic": return callAnthropic(env, model, messages, maxTokens);
    case "openai": return callOpenAi(env, model, messages, maxTokens);
    case "gemini": return callGemini(env, model, messages, maxTokens);
    default: return callWorkersAi(env, model, messages, maxTokens);
  }
}

/** US$ por milhão de tokens (entrada, saída) dos modelos sugeridos — só para a estimativa de gasto.
 * Modelo fora da tabela: usa uma estimativa pessimista (ver WORST_EXTERNAL em aiguard.ts). */
export const EXTERNAL_RATES: Record<string, [number, number]> = {
  "claude-haiku-4-5": [1, 5],
  "claude-sonnet-4-5": [3, 15],
  "gpt-4o-mini": [0.15, 0.6],
  "gpt-4o": [2.5, 10],
  "gemini-2.0-flash": [0.1, 0.4],
  "gemini-1.5-pro": [1.25, 5],
};
