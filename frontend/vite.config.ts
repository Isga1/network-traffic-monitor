import { fileURLToPath, URL } from "node:url";

import { readFileSync } from "node:fs";
import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";
import tailwindcss from "@tailwindcss/vite";
import vueDevTools from "vite-plugin-vue-devtools";

// https://vite.dev/config/
export default defineConfig({
  define: { __MONITOR_VERSION__: JSON.stringify(readFileSync(new URL("../VERSION", import.meta.url), "utf8").trim()) },
  plugins: [vue(), tailwindcss(), vueDevTools()],
  build: {
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [{ name: "zrender", test: /[\\/]node_modules[\\/]zrender[\\/]/ }],
        },
      },
    },
  },
  server: {
    host: "127.0.0.1",
    proxy: { "/api": "http://127.0.0.1:8765" },
  },
  resolve: {
    alias: {
      "@": fileURLToPath(new URL("./src", import.meta.url)),
    },
  },
});
