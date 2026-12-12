import { existsSync, readdirSync, statSync } from "node:fs";
import { dirname, resolve as pathResolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "../node_modules/.pnpm/typescript@5.4.5/node_modules/typescript/lib/typescript.js";

const EXTENSIONS = [".ts", ".tsx", ".js", ".mjs", ".cjs", ".json"];
const srcDir = fileURLToPath(new URL("../src/", import.meta.url));

function resolveRelativeFile(parentURL, specifier) {
    const parentFile = fileURLToPath(parentURL);
    const base = pathResolve(dirname(parentFile), specifier);
    const candidates = [];
    for (const ext of EXTENSIONS) {
        candidates.push(base + ext);
        candidates.push(`${base}/index${ext}`);
    }
    for (const candidate of candidates) {
        if (existsSync(candidate) && statSync(candidate).isFile()) {
            return pathToFileURL(candidate).href;
        }
    }
    return null;
}

function walkTs(dir, files) {
    for (const entry of readdirSync(dir)) {
        const full = pathResolve(dir, entry);
        const info = statSync(full);
        if (info.isDirectory()) {
            walkTs(full, files);
        } else if (entry.endsWith(".ts") && !entry.endsWith(".d.ts")) {
            files.push(full);
        }
    }
}

let compiled = null;

function compiledSources() {
    if (compiled) {
        return compiled;
    }
    const files = [];
    walkTs(srcDir, files);
    const options = {
        module: ts.ModuleKind.ESNext,
        target: ts.ScriptTarget.ESNext,
        moduleResolution: ts.ModuleResolutionKind.Bundler,
        strict: false,
        skipLibCheck: true,
        noEmitOnError: false,
        sourceMap: false,
        inlineSourceMap: false,
        declaration: false,
    };
    const program = ts.createProgram(files, options);
    compiled = new Map();
    program.emit(undefined, (fileName, output) => {
        if (!fileName.endsWith(".js")) {
            return;
        }
        const sourceName = fileName.replace(/\.js$/, ".ts");
        compiled.set(pathToFileURL(sourceName).href, output);
    });
    return compiled;
}

export async function resolve(specifier, context, nextResolve) {
    const isRelative = specifier.startsWith(".");
    const hasExtension = /\.(mjs|cjs|js|json|node|ts|tsx|cts|mts)$/.test(specifier);
    if (isRelative && !hasExtension && context.parentURL) {
        const url = resolveRelativeFile(context.parentURL, specifier);
        if (url) {
            return { url, shortCircuit: true };
        }
    }
    return nextResolve(specifier, context);
}

export async function load(url, context, nextLoad) {
    if (url.endsWith(".ts")) {
        const source = compiledSources().get(url);
        if (source == null) {
            throw new Error(`TypeScript emit missing for ${url}`);
        }
        return {
            format: "module",
            source,
            shortCircuit: true,
        };
    }
    return nextLoad(url, context);
}
