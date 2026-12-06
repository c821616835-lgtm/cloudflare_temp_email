import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const workerDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = path.resolve(workerDir, "..");
const require = createRequire(path.join(workerDir, "package.json"));
const wranglerDir = path.dirname(require.resolve("wrangler/package.json"));
const esbuildPkg = require.resolve("esbuild/package.json", { paths: [wranglerDir] });
const esbuildBin = path.join(path.dirname(esbuildPkg), "bin", "esbuild");
const outfile = path.join(mkdtempSync(path.join(tmpdir(), "admin-password-guessing-")), "test.cjs");
const entry = path.join(workerDir, "tests", "admin_password_guessing.test.ts");
const emailStub = path.join(workerDir, "tests", "stubs", "cloudflare-email.mjs");
const socketsStub = path.join(workerDir, "tests", "stubs", "cloudflare-sockets.mjs");

const build = spawnSync(esbuildBin, [
    entry,
    "--bundle",
    "--platform=node",
    "--format=cjs",
    `--outfile=${outfile}`,
    `--define:__TEST_REPO_ROOT__=${JSON.stringify(repoRoot)}`,
    `--alias:cloudflare:email=${emailStub}`,
    `--alias:cloudflare:sockets=${socketsStub}`,
], { stdio: "inherit" });

if (build.status !== 0) {
    process.exit(build.status ?? 1);
}

const run = spawnSync(process.execPath, [outfile], { stdio: "inherit" });
process.exit(run.status ?? 1);
