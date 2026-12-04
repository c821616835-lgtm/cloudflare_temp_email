// Lets the worker module graph load under Node. The webhook path under test
// uses global fetch, not these Cloudflare-only modules.
const Module = require('node:module');
const path = require('node:path');

const stub = path.join(__dirname, 'cloudflare-stub.cjs');
const original = Module._resolveFilename;
Module._resolveFilename = function resolveCloudflare(request, parent, isMain, options) {
    if (typeof request === 'string' && request.startsWith('cloudflare:')) {
        return stub;
    }
    return original.call(this, request, parent, isMain, options);
};
