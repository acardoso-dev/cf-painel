import { describe, expect, it } from "vitest";
import { cacheScope, resolvePrincipal } from "../src/authz";

const req = new Request("https://painel.exemplo.com/api/me");
const who = { email: "ana@empresa.com", sessionStart: Date.now() };
const role = async (env: Record<string, string>) => (await resolvePrincipal(req, { DB: {} as any, ...env } as any, who, null)).role;

describe("resolvePrincipal", () => {
  it("ANALYSTS vazio com ALLOW_WRITE=true falha fechado: leitor", async () => {
    expect(await role({ ALLOW_WRITE: "true", ANALYSTS: "" })).toBe("viewer");
  });
  it("ANALYSTS vazio com escrita desligada mantém o modo de usuário único", async () => {
    expect(await role({ ALLOW_WRITE: "false", ANALYSTS: "" })).toBe("analyst");
  });
  it("e-mail listado vira analista; outro vira leitor", async () => {
    expect(await role({ ALLOW_WRITE: "true", ANALYSTS: "ana@empresa.com" })).toBe("analyst");
    expect(await role({ ALLOW_WRITE: "true", ANALYSTS: "bia@empresa.com" })).toBe("viewer");
  });
});

describe("cacheScope", () => {
  it("separa o cache por papel", async () => {
    const base = { ...who, zoneNames: null, groups: [] };
    expect(cacheScope({ ...base, role: "analyst" })).not.toBe(cacheScope({ ...base, role: "viewer" }));
  });
});
