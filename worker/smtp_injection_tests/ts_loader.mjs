// Loads the worker's TypeScript source and redirects cloudflare:sockets to the
// TCP shim so the real worker-mailer client can run under Node.

import { existsSync, readdirSync } from "node:fs";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const pnpmDir = fileURLToPath(new URL("../node_modules/.pnpm/", import.meta.url));
const esbuildDir = readdirSync(pnpmDir).find((name) => name.startsWith("esbuild@"));
if (!esbuildDir) {
    throw new Error("esbuild is not installed; run pnpm install in worker/");
}
const { transform } = await import(pathToFileURL(
    path.join(pnpmDir, esbuildDir, "node_modules/esbuild/lib/main.js"),
).href);

const socketsShim = new URL("./cloudflare_sockets_shim.mjs", import.meta.url).href;

export async function resolve(specifier, context, nextResolve) {
    if (specifier === "cloudflare:sockets") {
        return { url: socketsShim, shortCircuit: true };
    }
    // Workers load worker-mailer's ESM build. Node's CJS "main" entry
    // require()s cloudflare:sockets and is not the build this product runs.
    if (specifier === "worker-mailer" || specifier.startsWith("worker-mailer/")) {
        const resolved = await nextResolve(specifier, context);
        const url = resolved.url.endsWith("/dist/index.js")
            ? resolved.url.replace(/\/dist\/index\.js$/, "/dist/index.mjs")
            : resolved.url;
        return { ...resolved, url, shortCircuit: true };
    }
    if ((specifier.startsWith(".") || specifier.startsWith("/")) && !path.extname(specifier)) {
        const parentPath = fileURLToPath(context.parentURL);
        const base = path.resolve(path.dirname(parentPath), specifier);
        const candidates = [
            `${base}.ts`,
            `${base}.tsx`,
            `${base}.js`,
            `${base}.mjs`,
            path.join(base, "index.ts"),
            path.join(base, "index.js"),
        ];
        for (const candidate of candidates) {
            if (existsSync(candidate)) {
                return { url: pathToFileURL(candidate).href, shortCircuit: true };
            }
        }
    }
    return nextResolve(specifier, context);
}

export async function load(url, context, nextLoad) {
    if (url.endsWith(".ts") || url.endsWith(".tsx")) {
        const source = await readFile(fileURLToPath(url), "utf8");
        const transformed = await transform(source, {
            loader: "ts",
            format: "esm",
            sourcefile: fileURLToPath(url),
        });
        return {
            format: "module",
            source: transformed.code,
            shortCircuit: true,
        };
    }
    return nextLoad(url, context);
}
