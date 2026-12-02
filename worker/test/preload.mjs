import Module from "node:module";
import { fileURLToPath } from "node:url";

const stub = fileURLToPath(new URL("./cloudflare-sockets-stub.cjs", import.meta.url));
const resolveFilename = Module._resolveFilename;
Module._resolveFilename = function (request, parent, isMain, options) {
    if (request === "cloudflare:sockets") {
        return stub;
    }
    return resolveFilename.call(this, request, parent, isMain, options);
};
