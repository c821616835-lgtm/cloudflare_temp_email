import Module, { register } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const stub = path.join(path.dirname(fileURLToPath(import.meta.url)), 'cloudflare-stubs.cjs');
const originalResolve = Module._resolveFilename;
Module._resolveFilename = function resolveFilename(request, parent, isMain, options) {
    if (request === 'cloudflare:sockets' || request === 'cloudflare:email') {
        return stub;
    }
    return originalResolve.call(this, request, parent, isMain, options);
};

// Let the test file import the worker's TypeScript sources without a bundler.
register('./ts-hooks.mjs', import.meta.url);
