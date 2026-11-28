import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL(".", import.meta.url));

// O build vai para ../public, que é o diretório de assets do Worker (wrangler.toml).
export default defineConfig({
  root,
  plugins: [react(), tailwindcss()],
  build: {
    outDir: "../public",
    emptyOutDir: true,
    chunkSizeWarningLimit: 1500,
  },
  server: {
    // Em desenvolvimento, a API vem do `wrangler dev` (porta 8787).
    proxy: { "/api": "http://localhost:8787" },
  },
});
