const Module = require("node:module");
const path = require("node:path");

const here = __dirname;
const original = Module._resolveFilename;

Module._resolveFilename = function (request, parent, isMain, options) {
    if (request === "cloudflare:sockets") {
        return path.join(here, "cloudflare-sockets-mock.cjs");
    }
    if (request === "cloudflare:email") {
        return path.join(here, "cloudflare-email-mock.cjs");
    }
    return original.call(this, request, parent, isMain, options);
};
