import { describe, expect, it } from "vitest";
import { FLAG, classify, uaTool } from "../src/hunting";

describe("classify (hunting)", () => {
  it("path traversal", () => {
    const c = classify("/download", "?file=../../etc/passwd", "Mozilla/5.0", {});
    expect(c.flags & FLAG.TRAVERSAL).toBeTruthy();
  });
  it("arquivo sensível", () => {
    const c = classify("/.env", "", "Mozilla/5.0", {});
    expect(c.flags & (FLAG.SENSITIVE | FLAG.SECRETS)).toBeTruthy();
  });
  it("traversal codificado também é pego", () => {
    const c = classify("/x", "?f=%2e%2e%2f%2e%2e%2fetc%2fpasswd", "Mozilla/5.0", {});
    expect(c.flags & FLAG.TRAVERSAL).toBeTruthy();
  });
  it("requisição comum não tem sinais de ataque", () => {
    const c = classify("/produtos/camisa-azul", "?cor=azul", "Mozilla/5.0 (Windows NT 10.0) Chrome/120", {});
    expect(c.flags & (FLAG.TRAVERSAL | FLAG.SECRETS | FLAG.WEBSHELL | FLAG.CMD_EXEC)).toBe(0);
  });
});

describe("uaTool", () => {
  it("vazio", () => expect(uaTool("")).toBe("(vazio)"));
  it("identifica scanner conhecido", () => expect(uaTool("sqlmap/1.7")).toBeTruthy());
});
