const Module = require("module");
const path = require("path");

const stub = path.join(__dirname, "cloudflare-sockets-stub.cjs");
const resolveFilename = Module._resolveFilename;
Module._resolveFilename = function (request, parent, isMain, options) {
    if (request === "cloudflare:sockets") {
        return stub;
    }
    return resolveFilename.call(this, request, parent, isMain, options);
};
