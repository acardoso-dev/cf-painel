import { describe, expect, it } from "vitest";
import { aiLimits, reserve, AiBlocked } from "../src/aiguard";
import { configuredProvider, DEFAULT_MODEL } from "../src/llm";

// D1 mínimo e com estado real para ai_usage_external (dia/quem/provedor), o bastante para exercitar
// reserve()/settle()/release() de um provedor pago sem precisar simular SQLite por inteiro.
function fakeDb() {
  const rows = new Map<string, { calls: number; cost_usd: number; blocked: number }>();
  const key = (day: string, who: string, provider: string) => `${day}|${who}|${provider}`;
  const get = (day: string, who: string, provider: string) => rows.get(key(day, who, provider)) ?? { calls: 0, cost_usd: 0, blocked: 0 };
  return {
    prepare(sql: string) {
      return {
        bind(...args: unknown[]) {
          return {
            async run() {
              if (sql.includes("INSERT INTO ai_usage_external") && sql.includes("blocked")) {
                const [day, provider] = args as [string, string];
                const r = get(day, "*", provider); rows.set(key(day, "*", provider), { ...r, blocked: r.blocked + 1 });
              } else if (sql.includes("INSERT INTO ai_usage_external") && sql.includes("WHERE calls <")) {
                // UPSERT condicional do total global: só grava se couber nos tetos (changes 0 = estourou)
                const [day, provider, est, capCalls, capUsd] = args as [string, string, number, number, number];
                const r = get(day, "*", provider);
                if (!(r.calls < capCalls && r.cost_usd + est <= capUsd)) return { meta: { changes: 0 } };
                rows.set(key(day, "*", provider), { calls: r.calls + 1, cost_usd: r.cost_usd + est, blocked: r.blocked });
                return { meta: { changes: 1 } };
              } else if (sql.includes("INSERT INTO ai_usage_external")) {
                const [day, who, provider, est] = args as [string, string, string, number];
                const r = get(day, who, provider); rows.set(key(day, who, provider), { calls: r.calls + 1, cost_usd: r.cost_usd + est, blocked: r.blocked });
              } else if (sql.includes("UPDATE ai_usage_external SET cost_usd")) {
                const [delta, day, who, provider] = args as [number, string, string, string];
                const r = get(day, who, provider); rows.set(key(day, who, provider), { ...r, cost_usd: Math.max(0, r.cost_usd + delta) });
              } else if (sql.includes("UPDATE ai_usage_external SET calls")) {
                const [est, day, who, provider] = args as [number, string, string, string];
                const r = get(day, who, provider); rows.set(key(day, who, provider), { ...r, calls: Math.max(0, r.calls - 1), cost_usd: Math.max(0, r.cost_usd - est) });
              }
              return { meta: { changes: 1 } };
            },
            async all() {
              if (sql.includes("FROM ai_usage_external")) {
                const [day, provider, who] = args as [string, string, string];
                const results = ["*", who].filter((w, i, a) => a.indexOf(w) === i).map((w) => ({ who: w, ...get(day, w, provider) }));
                return { results };
              }
              return { results: [] };
            },
          };
        },
      };
    },
    async batch(stmts: { run: () => Promise<unknown> }[]) { return Promise.all(stmts.map((s) => s.run())); },
  } as any;
}

describe("llm provider config", () => {
  it("usa workers-ai como padrão quando AI_PROVIDER não está definido ou é inválido", () => {
    expect(configuredProvider({} as any)).toBe("workers-ai");
    expect(configuredProvider({ AI_PROVIDER: "bing-chat" } as any)).toBe("workers-ai");
    expect(configuredProvider({ AI_PROVIDER: "anthropic" } as any)).toBe("anthropic");
  });
  it("tem um modelo padrão sugerido para cada provedor", () => {
    expect(DEFAULT_MODEL["workers-ai"]).toMatch(/^@cf\//);
    expect(DEFAULT_MODEL.anthropic).toBeTruthy();
    expect(DEFAULT_MODEL.openai).toBeTruthy();
    expect(DEFAULT_MODEL.gemini).toBeTruthy();
  });
});

describe("aiguard com provedor externo (US$, tabela separada da franquia do Workers AI)", () => {
  const baseEnv = () => ({ DB: fakeDb(), AI_PROVIDER: "anthropic", AI_DAILY_USD_EXTERNAL: "0.01", AI_DAILY_CALLS: "5", AI_USER_DAILY_CALLS: "5" } as any);

  it("reserva, assenta o custo real e libera o restante para o próximo dia", async () => {
    const env = baseEnv();
    const L = aiLimits(env);
    expect(L.provider).toBe("anthropic");
    const slot = await reserve(env, "ana@empresa.com", 100);
    expect(slot.est).toBeGreaterThan(0);
    await slot.settle(0.001); // custo real bem menor que a estimativa pessimista
  });

  it("bloqueia (AiBlocked) ao estourar o teto diário em US$", async () => {
    const env = baseEnv(); // teto de US$0,01/dia é pequeno o bastante para estourar numa única chamada pessimista
    await expect(reserve(env, "ana@empresa.com", 50_000)).rejects.toBeInstanceOf(AiBlocked);
  });
});
