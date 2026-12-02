import fs from "node:fs";
import path from "node:path";
import { createRequire, registerHooks } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

function loadEsbuild() {
    const pnpmDir = fileURLToPath(new URL("../../node_modules/.pnpm", import.meta.url));
    const entries = fs.readdirSync(pnpmDir);
    const match = entries.find((entry) => entry.startsWith("esbuild@"));
    if (!match) {
        throw new Error("esbuild was not installed with the worker dependencies");
    }
    const esbuildEntry = path.join(pnpmDir, match, "node_modules/esbuild/package.json");
    return createRequire(esbuildEntry)("esbuild");
}

const esbuild = loadEsbuild();

const emailModuleUrl = "cloudflare:email";
const socketsModuleUrl = "cloudflare:sockets";

function resolveRelative(specifier, parentURL) {
    if (!parentURL || !specifier.startsWith(".")) {
        return null;
    }
    const parentPath = fileURLToPath(parentURL);
    const base = path.resolve(path.dirname(parentPath), specifier);
    const candidates = [
        base,
        `${base}.ts`,
        `${base}.tsx`,
        `${base}.js`,
        `${base}.mjs`,
        path.join(base, "index.ts"),
        path.join(base, "index.js"),
        path.join(base, "index.mjs"),
    ];
    for (const candidate of candidates) {
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
            return pathToFileURL(candidate).href;
        }
    }
    return null;
}

registerHooks({
    resolve(specifier, context, nextResolve) {
        if (specifier === "cloudflare:email") {
            return {
                url: emailModuleUrl,
                shortCircuit: true,
            };
        }
        if (specifier === "cloudflare:sockets") {
            return {
                url: socketsModuleUrl,
                shortCircuit: true,
            };
        }
        try {
            return nextResolve(specifier, context);
        } catch (error) {
            const relative = resolveRelative(specifier, context.parentURL);
            if (!relative) {
                throw error;
            }
            return {
                url: relative,
                shortCircuit: true,
            };
        }
    },
    load(url, context, nextLoad) {
        if (url === socketsModuleUrl) {
            return {
                format: "commonjs",
                shortCircuit: true,
                source: [
                    "exports.connect = function connect() {",
                    "    throw new Error(\"cloudflare:sockets connect was called\");",
                    "};",
                    "",
                ].join("\n"),
            };
        }
        if (url === emailModuleUrl) {
            return {
                format: "module",
                shortCircuit: true,
                source: [
                    "export class EmailMessage {",
                    "    constructor(from, to, raw) {",
                    "        this.from = from;",
                    "        this.to = to;",
                    "        this.raw = raw;",
                    "    }",
                    "}",
                    "",
                ].join("\n"),
            };
        }
        if (url.startsWith("file:") && (url.endsWith(".ts") || url.endsWith(".tsx"))) {
            const filename = fileURLToPath(url);
            const source = fs.readFileSync(filename, "utf8");
            const transformed = esbuild.transformSync(source, {
                loader: url.endsWith(".tsx") ? "tsx" : "ts",
                format: "esm",
                sourcefile: filename,
                target: "esnext",
            });
            return {
                format: "module",
                shortCircuit: true,
                source: transformed.code,
            };
        }
        return nextLoad(url, context);
    },
});
