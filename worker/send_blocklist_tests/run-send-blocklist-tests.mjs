import { createRequire } from "node:module";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import fs from "node:fs";

const here = path.dirname(fileURLToPath(import.meta.url));
const workerDir = path.resolve(here, "..");
const requireFromWorker = createRequire(path.join(workerDir, "package.json"));
const esbuild = createRequire(requireFromWorker.resolve("wrangler/package.json"))("esbuild");

const outfile = path.join("/tmp", "send-blocklist-case.test.cjs");

await esbuild.build({
    entryPoints: [path.join(here, "send_blocklist_case.test.ts")],
    bundle: true,
    platform: "node",
    format: "cjs",
    target: "node22",
    outfile,
    external: ["cloudflare:sockets", "cloudflare:email"],
    sourcemap: "inline",
    logLevel: "warning",
});

const child = spawn(process.execPath, [
    "--require",
    path.join(here, "preload-cloudflare-mocks.cjs"),
    "--import",
    path.join(here, "register-cloudflare-mocks.mjs"),
    "--test",
    "--test-concurrency=1",
    outfile,
], {
    cwd: workerDir,
    stdio: "inherit",
});

let exitCode = 1;
try {
    exitCode = await new Promise((resolve) => {
        child.on("exit", (code) => resolve(code ?? 1));
    });
} finally {
    fs.rmSync(outfile, { force: true });
}
process.exit(exitCode);
