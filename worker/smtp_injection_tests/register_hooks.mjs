import { register } from "node:module";

await register("./ts_loader.mjs", {
    parentURL: import.meta.url,
});
