import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { mkdirSync, realpathSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const workerRoot = join(here, "..");
const wranglerPackage = realpathSync(join(workerRoot, "node_modules/wrangler/package.json"));
const require = createRequire(wranglerPackage);
const esbuildBin = require.resolve("esbuild/bin/esbuild");
const outdir = join(here, ".cache");
const outfile = join(outdir, "telegram-unbind-authorization.test.mjs");
mkdirSync(outdir, { recursive: true });

const build = spawnSync(process.execPath, [
    esbuildBin,
    join(here, "telegram_unbind_authorization.test.ts"),
    "--bundle",
    "--platform=node",
    "--format=esm",
    "--packages=external",
    `--outfile=${outfile}`,
], { stdio: "inherit", cwd: workerRoot });

if (build.status !== 0) {
    rmSync(outdir, { recursive: true, force: true });
    process.exit(build.status ?? 1);
}

const test = spawnSync(process.execPath, [
    "--require", join(here, "preload-cloudflare-stub.cjs"),
    "--test",
    outfile,
], {
    stdio: "inherit",
    cwd: workerRoot,
});

rmSync(outdir, { recursive: true, force: true });
process.exit(test.status ?? 1);
