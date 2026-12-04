import Module from 'node:module';
import { register } from 'node:module';
import { fileURLToPath } from 'node:url';

// worker-mailer@1.1.5 loads cloudflare:sockets with require() at import time.
// The ESM resolve hook does not see that require. Login does not open a socket.
const socketsStubPath = fileURLToPath(new URL('./cloudflare-sockets-stub.cjs', import.meta.url));
const originalResolveFilename = Module._resolveFilename;
Module._resolveFilename = function (request, parent, isMain, options) {
    if (request === 'cloudflare:sockets') {
        return socketsStubPath;
    }
    return originalResolveFilename.call(this, request, parent, isMain, options);
};

await register(new URL('./register-ts.mjs', import.meta.url), import.meta.url);
