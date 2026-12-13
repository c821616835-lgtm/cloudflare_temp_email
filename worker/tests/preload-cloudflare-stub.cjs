const { registerHooks } = require("node:module");
const { pathToFileURL } = require("node:url");
const stubUrl = pathToFileURL(require.resolve("./cloudflare-sockets-stub.cjs")).href;

registerHooks({
    resolve(specifier, context, nextResolve) {
        if (typeof specifier === "string" && specifier.startsWith("cloudflare:")) {
            return { url: stubUrl, shortCircuit: true };
        }
        return nextResolve(specifier, context);
    },
});
