import { defineConfig } from "vite";
import preact from "@preact/preset-vite";

export default defineConfig({
  plugins: [preact()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    // These are pages of their own because each needs a looser content security policy.
    rolldownOptions: { input: ["index.html", "remote-shell.html", "private-desktop.html", "console-takeover.html"] },
  },
});
