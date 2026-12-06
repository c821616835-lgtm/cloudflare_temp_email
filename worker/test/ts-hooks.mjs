import { createRequire } from 'node:module';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const require = createRequire(import.meta.url);

function loadTypeScript() {
    const store = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../node_modules/.pnpm');
    const entry = readdirSync(store).find((name) => name.startsWith('typescript@'));
    if (!entry) {
        throw new Error('typescript is not installed; run pnpm install in worker/');
    }
    return require(path.join(store, entry, 'node_modules/typescript/lib/typescript.js'));
}

const ts = loadTypeScript();

function asFile(candidate) {
    try {
        return statSync(candidate).isFile() ? candidate : null;
    } catch {
        return null;
    }
}

const CLOUDFLARE_STUB = pathToFileURL(
    path.join(path.dirname(fileURLToPath(import.meta.url)), 'cloudflare-stubs.cjs')
).href;

export async function resolve(specifier, context, nextResolve) {
    if (specifier === 'cloudflare:sockets' || specifier === 'cloudflare:email') {
        return nextResolve(CLOUDFLARE_STUB, context);
    }
    if (specifier.startsWith('.') || specifier.startsWith('/')) {
        const parentPath = context.parentURL
            ? fileURLToPath(context.parentURL)
            : process.cwd();
        const base = specifier.startsWith('/')
            ? specifier
            : path.resolve(path.dirname(parentPath), specifier);
        const candidates = [
            base,
            `${base}.ts`,
            `${base}.tsx`,
            `${base}.js`,
            `${base}.mjs`,
            path.join(base, 'index.ts'),
            path.join(base, 'index.js'),
        ];
        for (const candidate of candidates) {
            const file = asFile(candidate);
            if (file) {
                return nextResolve(pathToFileURL(file).href, context);
            }
        }
    }
    return nextResolve(specifier, context);
}

export async function load(url, context, nextLoad) {
    if (url.endsWith('.ts') || url.endsWith('.tsx')) {
        const source = readFileSync(fileURLToPath(url), 'utf8');
        const transpiled = ts.transpileModule(source, {
            compilerOptions: {
                module: ts.ModuleKind.ESNext,
                target: ts.ScriptTarget.ESNext,
                moduleResolution: ts.ModuleResolutionKind.Bundler,
                importsNotUsedAsValues: ts.ImportsNotUsedAsValues.Remove,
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
