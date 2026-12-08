import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// In dev, forward /api to the Go server so the browser sees one origin
// (no CORS needed, and EventSource works unchanged).
export default defineConfig({
  plugins: [react()],
  server: { proxy: { "/api": "http://127.0.0.1:8080" } },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test-setup.ts"],
    restoreMocks: true,
  },
});
