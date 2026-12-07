import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";
import { fileURLToPath } from "node:url";

export default defineWorkersConfig({
    resolve: {
        alias: {
            mimetext: fileURLToPath(
                new URL("./node_modules/mimetext/dist/mimetext.browser.es.js", import.meta.url)
            ),
        },
    },
    test: {
        include: ["tests/**/*.test.ts"],
        poolOptions: {
            workers: {
                wrangler: { configPath: "./wrangler.test.toml" },
                miniflare: {},
            },
        },
    },
});
