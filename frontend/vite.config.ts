import { fileURLToPath, URL } from "node:url";

import { readFileSync } from "node:fs";
import { defineConfig, loadEnv } from "vite";
import vue from "@vitejs/plugin-vue";
import tailwindcss from "@tailwindcss/vite";
import vueDevTools from "vite-plugin-vue-devtools";

const DEFAULT_API_TARGET = "http://127.0.0.1:8765";

function resolveApiTarget(env: Record<string, string>) {
  const port = env.MONITOR_PORT?.trim();
  const raw = env.VITE_API_TARGET?.trim() || (port ? `http://127.0.0.1:${port}` : DEFAULT_API_TARGET);
  let target: URL;
  try {
    target = new URL(raw);
  } catch {
    throw new Error(`Invalid API target: ${raw}`);
  }
  if (target.protocol !== "http:" && target.protocol !== "https:") {
    throw new Error(`API target must be an http(s) URL: ${raw}`);
  }
  return target.origin;
}

// https://vite.dev/config/
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), ["VITE_", "MONITOR_"]);
  const apiTarget = resolveApiTarget(env);
  return {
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
      proxy: {
        "/api": {
          target: apiTarget,
          changeOrigin: true,
          configure: (proxy) => {
            proxy.on("proxyReq", (proxyReq, request) => {
              const origin = request.headers.origin;
              const host = request.headers.host;
              if (!origin || !host) return;
              try {
                if (new URL(origin).host.toLowerCase() === host.toLowerCase()) {
                  proxyReq.setHeader("Origin", apiTarget);
                }
              } catch {
                // Leave malformed Origin headers for the backend to reject.
              }
            });
          },
        },
      },
    },
    resolve: {
      alias: {
        "@": fileURLToPath(new URL("./src", import.meta.url)),
      },
    },
  };
});
