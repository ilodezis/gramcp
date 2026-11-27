import fs from "node:fs";
import path from "node:path";
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

function preserveDistGitkeep(): Plugin {
  return {
    name: "preserve-dist-gitkeep",
    closeBundle() {
      const distDir = path.resolve(import.meta.dirname, "../assets/settings/dist");
      fs.mkdirSync(distDir, { recursive: true });
      fs.writeFileSync(path.join(distDir, ".gitkeep"), "");
    },
  };
}

export default defineConfig({
  base: "/settings/",
  define: {
    // Invalidates query snapshots persisted by a previous build.
    __APP_BUILD_ID__: JSON.stringify(Date.now().toString(36)),
  },
  plugins: [react(), tailwindcss(), preserveDistGitkeep()],
  build: {
    outDir: "../assets/settings/dist",
    emptyOutDir: true,
    sourcemap: false,
    assetsInlineLimit: 0,
  },
  server: {
    proxy: {
      "/settings/api": "http://127.0.0.1:8020",
      "/oauth": "http://127.0.0.1:8020",
    },
  },
});
