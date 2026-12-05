import { describe, expect, it } from "vitest";
import { verifyAccess } from "../src/access";

describe("DEV_BYPASS_ACCESS", () => {
  const env = { DEV_BYPASS_ACCESS: "true", ACCESS_TEAM_DOMAIN: "t.cloudflareaccess.com", ACCESS_AUD: "aud" } as any;
  it("vale só em loopback sem cf-ray", async () => {
    expect((await verifyAccess(new Request("http://localhost:8787/"), env))?.dev).toBe(true);
  });
  it("não vale se a requisição veio pela borda (cf-ray)", async () => {
    expect(await verifyAccess(new Request("http://localhost/", { headers: { "cf-ray": "abc" } }), env)).toBeNull();
  });
  it("não vale em host público", async () => {
    expect(await verifyAccess(new Request("https://painel.exemplo.com/"), env)).toBeNull();
  });
});
