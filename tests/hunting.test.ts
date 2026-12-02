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
  it("callback OAST (SSRF/RCE cego)", () => {
    const c = classify("/fetch", "?url=http://x.burpcollaborator.net/a", "Mozilla/5.0", {});
    expect(c.flags & FLAG.OAST).toBeTruthy();
    expect(c.techniques).toContain("T1190");
  });
  it("NoSQL injection / prototype pollution", () => {
    const c = classify("/api/users", "?filter[$where]=1", "Mozilla/5.0", {});
    expect(c.flags & FLAG.NOSQLI).toBeTruthy();
  });
  it("CRLF / injeção de cabeçalho", () => {
    const c = classify("/redirect", "?to=%0d%0aset-cookie:foo=bar", "Mozilla/5.0", {});
    expect(c.flags & FLAG.CRLF).toBeTruthy();
  });
  it("open redirect", () => {
    const c = classify("/go", "?redirect=http://evil.example.com", "Mozilla/5.0", {});
    expect(c.flags & FLAG.OPEN_REDIRECT).toBeTruthy();
  });
  it("SSTI genérico (não só o PoC {{7*7}})", () => {
    const c = classify("/render", "?name={{self.__init__.__globals__}}", "Mozilla/5.0", {});
    expect(c.flags & FLAG.PAYLOAD).toBeTruthy();
    expect(c.techniques).toContain("T1190");
  });
  it("webshell estrutural (extensão dupla em pasta de upload)", () => {
    const c = classify("/uploads/avatar.jpg.php", "", "Mozilla/5.0", {});
    expect(c.flags & FLAG.WEBSHELL).toBeTruthy();
    expect(c.techniques).toContain("T1505.003");
  });
  it("CVE recente: SharePoint ToolShell", () => {
    const c = classify("/_layouts/15/ToolPane.aspx", "?DisplayMode=Edit", "Mozilla/5.0", {});
    expect(c.flags & FLAG.SENSITIVE).toBeTruthy();
  });
});

describe("uaTool", () => {
  it("vazio", () => expect(uaTool("")).toBe("(vazio)"));
  it("identifica scanner conhecido", () => expect(uaTool("sqlmap/1.7")).toBeTruthy());
});
