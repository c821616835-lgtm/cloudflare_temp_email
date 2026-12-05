import { registerHooks } from "node:module";
import { pathToFileURL } from "node:url";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));

registerHooks({
    resolve(specifier, context, nextResolve) {
        if (specifier === "cloudflare:sockets") {
            return {
                url: pathToFileURL(path.join(here, "cloudflare-sockets-mock.cjs")).href,
                shortCircuit: true,
            };
        }
        if (specifier === "cloudflare:email") {
            return {
                url: pathToFileURL(path.join(here, "cloudflare-email-mock.cjs")).href,
                shortCircuit: true,
            };
        }
        return nextResolve(specifier, context);
    },
});
