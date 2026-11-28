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

// Wrap workspace .cjs utility modules as ESM default exports during `vite` dev.
// Production builds (`vite build`) use Rollup's native CommonJS plugin.
function devCommonjsUtilsPlugin(): Plugin {
  return {
    name: "dev-commonjs-utils",
    apply: "serve",
    transform(code, id) {
      const cleanId = id.split("?", 1)[0];
      if (!cleanId.endsWith(".cjs") || cleanId.includes("node_modules")) {
        return null;
      }
      return {
        code: `const module = { exports: {} };\nconst exports = module.exports;\n${code}\nexport default module.exports;\n`,
        map: null,
      };
    },
  };
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [devCommonjsUtilsPlugin(), preserveDistGitkeepPlugin(), react(), tailwindcss()],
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
