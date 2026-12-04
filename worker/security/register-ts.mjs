import { createRequire, register } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const Module = require("node:module");
const socketsStub = fileURLToPath(new URL("./cloudflare-sockets-stub.cjs", import.meta.url));
const resolveFilename = Module._resolveFilename;
Module._resolveFilename = function (request, parent, isMain, options) {
    if (request === "cloudflare:sockets") {
        return socketsStub;
    }
    return resolveFilename.call(this, request, parent, isMain, options);
};

register(new URL("./register-ts-hooks.mjs", import.meta.url).href, {
    parentURL: import.meta.url,
});
