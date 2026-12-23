import { readFileSync } from "node:fs";
import { defineConfig, loadEnv, type Plugin } from "vite";
import { buildManifest } from "./manifest";

const pkg = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")) as { version: string };

function manifestPlugin(env: Record<string, string>): Plugin {
  return {
    name: "lime-manifest",
    generateBundle() {
      this.emitFile({ type: "asset", fileName: "manifest.json", source: JSON.stringify(buildManifest(env, pkg.version), null, 2) });
    },
  };
}

// Popup + background (ES module service worker). The content script is built
// separately as a single IIFE (vite.content.config.ts) because content scripts
// cannot load ES module chunks.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "VITE_");
  return {
    plugins: [manifestPlugin(env)],
    build: {
      outDir: "dist",
      emptyOutDir: true,
      target: "chrome116",
      modulePreload: false,
      sourcemap: mode !== "production",
      rollupOptions: {
        input: { popup: "popup.html", background: "src/background.ts" },
        output: { entryFileNames: "[name].js", chunkFileNames: "chunks/[name]-[hash].js", assetFileNames: "assets/[name]-[hash][extname]" },
      },
    },
  };
});
