import { defineConfig } from "vite";
import preact from "@preact/preset-vite";

export default defineConfig({
  plugins: [preact()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    // Remote Shell is a page of its own because it needs a looser content security policy.
    rolldownOptions: { input: ["index.html", "remote-shell.html"] },
  },
});
