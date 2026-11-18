// Builds the admin console's assets into the Python package, so an app
// installing NeoZen gets them without Node. Run `make assets` after
// changing a template's classes or a script, and commit the output.
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

const here = (path) => fileURLToPath(new URL(path, import.meta.url));

export default defineConfig({
  base: "./",
  publicDir: false,
  build: {
    outDir: here("../src/neozen/admin/static"),
    emptyOutDir: true,
    rollupOptions: {
      input: { admin: here("src/admin.js"), pico: here("src/pico.css") },
      output: {
        // Fixed names: templates link them with the package version.
        entryFileNames: "[name].js",
        chunkFileNames: "[name].js",
        assetFileNames: "[name][extname]",
      },
    },
  },
});
