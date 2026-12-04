import { createRequire } from 'node:module';
import { spawn } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { mkdir, rm } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const workerRoot = resolve(here, '..');
const wranglerPackage = realpathSync(resolve(workerRoot, 'node_modules/wrangler/package.json'));
const require = createRequire(wranglerPackage);
const esbuild = require('esbuild');

const outdir = resolve(here, '.generated');
const outfile = resolve(outdir, 'webhook_allowlist_ssrf.test.mjs');

await rm(outdir, { recursive: true, force: true });
await mkdir(outdir, { recursive: true });

let code = 1;
try {
    await esbuild.build({
        entryPoints: [resolve(here, 'webhook_allowlist_ssrf.test.ts')],
        bundle: true,
        format: 'esm',
        platform: 'node',
        target: 'node22',
        outfile,
        packages: 'external',
        external: ['cloudflare:email'],
        sourcemap: 'inline',
    });

    code = await new Promise((resolveExit, reject) => {
        const child = spawn(process.execPath, [
            '--require', resolve(here, 'register-cloudflare-stub.cjs'),
            '--test',
            outfile,
        ], {
            cwd: workerRoot,
            stdio: 'inherit',
        });
        child.on('error', reject);
        child.on('exit', (status) => resolveExit(status ?? 1));
    });
} finally {
    await rm(outdir, { recursive: true, force: true });
}
process.exit(code);
