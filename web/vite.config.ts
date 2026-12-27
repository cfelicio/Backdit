import fs from "node:fs";
import path from "node:path";
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

function preserveDistGitkeepPlugin(): Plugin {
  return {
    name: "preserve-dist-gitkeep",
    apply: "build",
    closeBundle() {
      const distDir = path.resolve(import.meta.dirname, "dist");
      fs.mkdirSync(distDir, { recursive: true });
      const gitkeep = path.join(distDir, ".gitkeep");
      if (!fs.existsSync(gitkeep)) {
        fs.writeFileSync(gitkeep, "");
      }
    },
  };
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [preserveDistGitkeepPlugin(), react(), tailwindcss()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:9011",
        changeOrigin: false,
      },
    },
  },
});
