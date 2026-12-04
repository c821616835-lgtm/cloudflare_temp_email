import { existsSync, readFileSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const requireTypeScript = createRequire(new URL(
    "../node_modules/.pnpm/typescript@5.4.5/node_modules/typescript/package.json",
    import.meta.url,
));
const typescript = requireTypeScript("typescript");

const sourceExtensions = [".ts", ".tsx", ".mts", ".js", ".mjs"];

export async function resolve(specifier, context, nextResolve) {
    if (specifier.startsWith(".") || specifier.startsWith("/")) {
        const parentPath = context.parentURL
            ? fileURLToPath(context.parentURL)
            : process.cwd();
        const base = path.resolve(path.dirname(parentPath), specifier);
        const candidates = [
            base,
            ...sourceExtensions.map((extension) => base + extension),
            ...sourceExtensions.map((extension) => path.join(base, `index${extension}`)),
        ];
        for (const candidate of candidates) {
            if (!existsSync(candidate) || !statSync(candidate).isFile()) {
                continue;
            }
            return {
                url: pathToFileURL(candidate).href,
                shortCircuit: true,
            };
        }
    }
    return nextResolve(specifier, context);
}

export async function load(url, context, nextLoad) {
    if (url.endsWith(".ts") || url.endsWith(".tsx") || url.endsWith(".mts")) {
        const transpiled = typescript.transpileModule(readFileSync(fileURLToPath(url), "utf8"), {
            compilerOptions: {
                module: typescript.ModuleKind.ESNext,
                target: typescript.ScriptTarget.ES2022,
                verbatimModuleSyntax: false,
            },
            fileName: fileURLToPath(url),
        });
        return {
            format: "module",
            source: transpiled.outputText,
            shortCircuit: true,
        };
    }
    return nextLoad(url, context);
}
