import { existsSync, readFileSync, readdirSync } from "node:fs";
import { registerHooks } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const pnpmDir = fileURLToPath(new URL("../node_modules/.pnpm", import.meta.url));
const esbuildDir = readdirSync(pnpmDir).find((name) => name.startsWith("esbuild@"));
if (!esbuildDir) {
    throw new Error("esbuild is not installed; run pnpm install in worker/");
}
const esbuildEntry = pathToFileURL(`${pnpmDir}/${esbuildDir}/node_modules/esbuild/lib/main.js`).href;
const { transformSync } = await import(esbuildEntry);

const stubUrl = new URL("./cloudflare-stubs.cjs", import.meta.url).href;
const extensions = [".ts", ".tsx", ".js", ".mjs", ".cjs", "/index.ts", "/index.js"];

registerHooks({
    resolve(specifier, context, nextResolve) {
        if (specifier.startsWith("cloudflare:")) {
            return { url: stubUrl, shortCircuit: true };
        }
        try {
            return nextResolve(specifier, context);
        } catch (error) {
            if (!context.parentURL || !(specifier.startsWith(".") || specifier.startsWith("/"))) {
                throw error;
            }
            const resolved = new URL(specifier, context.parentURL);
            for (const extension of extensions) {
                const candidate = new URL(resolved.href + extension);
                if (existsSync(fileURLToPath(candidate))) {
                    return { url: candidate.href, shortCircuit: true };
                }
            }
            throw error;
        }
    },
    load(url, context, nextLoad) {
        if (url.startsWith("file:") && (url.endsWith(".ts") || url.endsWith(".tsx") || url.endsWith(".mts"))) {
            const source = readFileSync(fileURLToPath(url), "utf8");
            const loader = url.endsWith(".tsx") ? "tsx" : "ts";
            const transformed = transformSync(source, {
                loader,
                format: "esm",
                sourcefile: url,
                target: "esnext",
            });
            return {
                format: "module",
                source: transformed.code,
                shortCircuit: true,
            };
        }
        return nextLoad(url, context);
    },
});
