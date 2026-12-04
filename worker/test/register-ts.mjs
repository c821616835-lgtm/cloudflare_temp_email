// Resolves the worker's extensionless TypeScript imports so Node can load the tests.
// Type-only imports such as Hono's Context are erased with the TypeScript compiler
// that wrangler already installs (typescript 5.4.5 in this lockfile). Node's
// stripTypeScriptTypes keeps those imports and then fails to load the module.
import { readdirSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, extname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { readFile } from 'node:fs/promises';

const require = createRequire(import.meta.url);

function loadTypeScript() {
    try {
        return require('typescript');
    } catch {
        const pnpmDir = fileURLToPath(new URL('../node_modules/.pnpm/', import.meta.url));
        const entry = readdirSync(pnpmDir).find((name) => name.startsWith('typescript@'));
        if (!entry) {
            throw new Error('typescript is not installed');
        }
        return require(join(pnpmDir, entry, 'node_modules/typescript/lib/typescript.js'));
    }
}

const ts = loadTypeScript();

const EXTENSIONS = ['.ts', '.tsx', '.js', '.mjs', '.cjs', '.json'];

function fileIfExists(candidate) {
    try {
        if (statSync(candidate).isFile()) {
            return pathToFileURL(candidate).href;
        }
    } catch {
        // try the next candidate
    }
    return null;
}

const socketsStub = new URL('./cloudflare-sockets-stub.cjs', import.meta.url).href;

export async function resolve(specifier, context, nextResolve) {
    if (specifier === 'cloudflare:sockets') {
        return { url: socketsStub, shortCircuit: true };
    }
    try {
        return await nextResolve(specifier, context);
    } catch (error) {
        if (!specifier.startsWith('.')) {
            throw error;
        }
        const parentPath = context.parentURL ? fileURLToPath(context.parentURL) : process.cwd();
        const base = join(dirname(parentPath), specifier);
        const candidates = [];
        if (extname(base)) {
            candidates.push(base);
        } else {
            for (const ext of EXTENSIONS) {
                candidates.push(base + ext);
            }
            for (const ext of EXTENSIONS) {
                candidates.push(join(base, 'index' + ext));
            }
        }
        for (const candidate of candidates) {
            const url = fileIfExists(candidate);
            if (url) {
                return { url, shortCircuit: true };
            }
        }
        throw error;
    }
}

export async function load(url, context, nextLoad) {
    if (url.endsWith('.ts') || url.endsWith('.tsx')) {
        const source = await readFile(fileURLToPath(url), 'utf8');
        const transpiled = ts.transpileModule(source, {
            compilerOptions: {
                module: ts.ModuleKind.ESNext,
                target: ts.ScriptTarget.ES2022,
            },
            fileName: fileURLToPath(url),
        });
        return {
            format: 'module',
            source: transpiled.outputText,
            shortCircuit: true,
        };
    }
    return nextLoad(url, context);
}
