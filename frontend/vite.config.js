import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

// Development / same-origin production: the API is proxied, so the HttpOnly refresh cookie (SameSite=Strict) works without CORS.
// Separate hosting (GitHub Pages + API elsewhere): build with
//   VITE_API_URL=https://<api-origin>   VITE_BASE=/<repo-name>/
// A Content-Security-Policy <meta> tag is injected at build time because static hosts cannot send headers.
const api = process.env.BHEESHMA_API || "http://127.0.0.1:8000";

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  const apiOrigin = (env.VITE_API_URL || "").replace(/\/+$/, "");
  return {
    base: env.VITE_BASE || "/",
    plugins: [
      react(),
      {
        name: "inject-csp",
        apply: "build",
        transformIndexHtml(html) {
          const csp = `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ${apiOrigin}; base-uri 'self'; form-action 'self'`;
          return html.replace("<head>", `<head>\n    <meta http-equiv="Content-Security-Policy" content="${csp}" />\n    <meta name="referrer" content="no-referrer" />`);
        },
      },
    ],
    server: { port: 5173, proxy: { "/api": api } },
    preview: { port: 5173, proxy: { "/api": api } },
  };
});
