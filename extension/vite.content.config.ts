import { defineConfig } from "vite";

export default defineConfig(({ mode }) => ({
  build: {
    outDir: "dist",
    emptyOutDir: false,
    target: "chrome116",
    sourcemap: mode !== "production",
    lib: { entry: "src/content.ts", formats: ["iife"], name: "limeContent", fileName: () => "content.js" },
  },
}));
