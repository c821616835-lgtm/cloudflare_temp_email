/**
 * Spec for the reserved-name block list.
 *
 * These tests fail while address creation checks the requested local part
 * before the role or environment prefix is applied, and while that comparison
 * is case-sensitive. They pass once the final local part is built first and
 * compared case-insensitively with the block keywords.
 *
 * Run from worker/:
 *   node --test blocklist_checks/reserved-name-blocklist.test.mjs
 */
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { fileURLToPath, pathToFileURL } from "node:url";
import test from "node:test";

const execFileAsync = promisify(execFile);
const workerDir = new URL("..", import.meta.url);
const repoDir = new URL("../..", import.meta.url);
const DOMAIN = "example.com";
const JWT_SECRET = "placeholder-jwt-secret";
const TELEGRAM_BOT_TOKEN = "placeholder-telegram-bot-token";
const BLOCK_KEY = "address_block_list";

const requireFromWorker = createRequire(new URL("./package.json", workerDir));

async function resolvePackage(name) {
    const root = new URL("./node_modules/.pnpm/", workerDir);
    const entries = await readdir(root);
    const dir = entries.find((entry) => entry.startsWith(`${name}@`));
    if (!dir) {
        throw new Error(`Cannot find installed package ${name}`);
    }
    return new URL(`./node_modules/.pnpm/${dir}/node_modules/${name}/`, workerDir);
}

let bundlePath;
let Miniflare;

const bundleDir = fileURLToPath(new URL("./.bundle/", import.meta.url));

async function bundleHarness() {
    await rm(bundleDir, { recursive: true, force: true });
    await mkdir(bundleDir, { recursive: true });
    const outdir = bundleDir;
    const configPath = join(outdir, "wrangler.toml");
    const main = new URL("./blocklist_checks/harness.ts", workerDir).pathname;
    await writeFile(configPath, [
        'name = "reserved-name-blocklist-test"',
        `main = ${JSON.stringify(main)}`,
        'compatibility_date = "2025-04-01"',
        'compatibility_flags = ["nodejs_compat"]',
        "",
    ].join("\n"));
    const wranglerBin = new URL("./node_modules/wrangler/bin/wrangler.js", workerDir).pathname;
    await execFileAsync(process.execPath, [
        wranglerBin,
        "deploy",
        "--dry-run",
        "--outdir", outdir,
        "--config", configPath,
        "--minify", "false",
    ], { cwd: fileURLToPath(workerDir) });
    const scriptPath = join(outdir, "harness.js");
    // The source map points outside this directory. workerd refuses those paths at startup.
    const source = await readFile(scriptPath, "utf8");
    await writeFile(scriptPath, source.replace(/\n\/\/# sourceMappingURL=.*\n?$/, "\n"));
    await rm(join(outdir, "harness.js.map"), { force: true });
    return scriptPath;
}

async function loadMiniflare() {
    const root = await resolvePackage("miniflare");
    const mod = await import(new URL("./dist/src/index.js", root));
    return mod.Miniflare;
}

function rawMail(to, messageId, body) {
    return [
        "From: sender@example.net",
        `To: ${to}`,
        `Subject: ${body}`,
        `Message-ID: ${messageId}`,
        "",
        body,
    ].join("\r\n");
}

async function applySchema(db) {
    const schema = await readFile(new URL("./db/schema.sql", repoDir), "utf8");
    const statements = schema
        .split(";")
        .map((statement) => statement.trim())
        .filter((statement) => statement.length > 0);
    for (const statement of statements) {
        await db.prepare(statement).run();
    }
}

async function setBlockList(db, keywords) {
    await db.prepare(
        "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)"
    ).bind(BLOCK_KEY, JSON.stringify(keywords)).run();
}

async function addressNames(db) {
    const { results } = await db.prepare("SELECT name FROM address ORDER BY id").all();
    return results.map((row) => row.name);
}

async function withSite(bindings, fn) {
    const persist = await mkdtemp(join(tmpdir(), "reserved-name-d1-"));
    const mf = new Miniflare({
        modules: true,
        scriptPath: bundlePath,
        modulesRoot: bundleDir,
        compatibilityDate: "2025-04-01",
        compatibilityFlags: ["nodejs_compat"],
        d1Databases: ["DB"],
        kvNamespaces: ["KV"],
        d1Persist: persist,
        kvPersist: persist,
        bindings: {
            JWT_SECRET,
            ENABLE_USER_CREATE_EMAIL: true,
            DOMAINS: [DOMAIN],
            DEFAULT_DOMAINS: [DOMAIN],
            ...bindings,
        },
    });
    try {
        const db = await mf.getD1Database("DB");
        await applySchema(db);
        await fn({ mf, db });
    } finally {
        await mf.dispose();
        await rm(persist, { recursive: true, force: true });
    }
}

async function createAddress(mf, { name, domain = DOMAIN, userToken } = {}) {
    const headers = { "content-type": "application/json" };
    if (userToken) {
        headers["x-user-token"] = userToken;
    }
    const response = await mf.dispatchFetch("https://worker.test/api/new_address", {
        method: "POST",
        headers,
        body: JSON.stringify({ name, domain }),
    });
    const text = await response.text();
    let body = null;
    try {
        body = JSON.parse(text);
    } catch {
        body = text;
    }
    return { status: response.status, body };
}

async function deliverAndRead(mf, to, credential) {
    const messageId = `<probe-${to}-${Date.now()}@example.net>`;
    const marker = `reserved-name-body-for-${to}`;
    const delivered = await mf.dispatchFetch("https://worker.test/__test/deliver", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
            from: "sender@example.net",
            to,
            messageId,
            raw: rawMail(to, messageId, marker),
        }),
    });
    assert.equal(delivered.status, 200, await delivered.text());
    if (!credential) {
        return { readable: false, results: [] };
    }
    const listed = await mf.dispatchFetch(
        "https://worker.test/api/mails?limit=10&offset=0",
        { headers: { authorization: `Bearer ${credential}` } },
    );
    const listedText = await listed.text();
    assert.equal(listed.status, 200, listedText);
    const payload = JSON.parse(listedText);
    const readable = (payload.results || []).some((row) =>
        row.address === to && String(row.raw).includes(marker)
    );
    return { readable, results: payload.results || [] };
}

function mailboxCredential(body) {
    if (!body || typeof body !== "object") return null;
    return body.jwt || null;
}

function assertNotOwned(created, names, forbidden, mail) {
    const address = String(created.body?.address || "");
    const owned = names.some((name) => name.toLowerCase() === forbidden.toLowerCase())
        || address.toLowerCase() === forbidden.toLowerCase()
        || mail?.readable === true;
    assert.equal(
        owned,
        false,
        `status=${created.status} address=${address} names=${names.join(",")} mailReadable=${mail?.readable}`,
    );
    assert.equal(created.status, 400, `body=${typeof created.body === "string" ? created.body : address}`);
}

async function signUserToken(userId) {
    const { Jwt } = await import(pathToFileURL(requireFromWorker.resolve("hono/utils/jwt")).href);
    return Jwt.sign({
        user_email: "member@example.com",
        user_id: userId,
        exp: Math.floor(Date.now() / 1000) + 3600,
        iat: Math.floor(Date.now() / 1000),
    }, JWT_SECRET, "HS256");
}

async function telegramInitData(userId) {
    const encoder = new TextEncoder();
    const params = new URLSearchParams();
    params.set("auth_date", String(Math.floor(Date.now() / 1000)));
    params.set("user", JSON.stringify({ id: userId }));
    params.sort();
    const dataToCheck = [...params.entries()].map(([key, value]) => `${key}=${value}`).join("\n");
    const cryptoKey = await crypto.subtle.importKey(
        "raw",
        encoder.encode("WebAppData"),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
    );
    const secretKeyBuffer = await crypto.subtle.sign(
        "HMAC",
        cryptoKey,
        encoder.encode(TELEGRAM_BOT_TOKEN),
    );
    const secretKey = await crypto.subtle.importKey(
        "raw",
        secretKeyBuffer,
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
    );
    const calcHmac = await crypto.subtle.sign("HMAC", secretKey, encoder.encode(dataToCheck));
    const hash = [...new Uint8Array(calcHmac)].map((b) => b.toString(16).padStart(2, "0")).join("");
    params.set("hash", hash);
    return params.toString();
}

test.before(async () => {
    bundlePath = await bundleHarness();
    Miniflare = await loadMiniflare();
});

test.after(async () => {
    await rm(bundleDir, { recursive: true, force: true });
});

test("environment prefix is applied after the block list and the blocked mailbox receives its mail", async () => {
    await withSite({ PREFIX: "ad" }, async ({ mf, db }) => {
        await setBlockList(db, ["admin"]);
        const created = await createAddress(mf, { name: "min" });
        const credential = mailboxCredential(created.body);
        const mail = await deliverAndRead(mf, "admin@example.com", credential);
        const names = await addressNames(db);
        assertNotOwned(created, names, "admin@example.com", mail);
    });
});

test("a requested name that only contains the keyword after the prefix is rejected", async () => {
    await withSite({ PREFIX: "ad" }, async ({ mf, db }) => {
        await setBlockList(db, ["admin"]);
        const created = await createAddress(mf, { name: "minx" });
        const names = await addressNames(db);
        assertNotOwned(created, names, "adminx@example.com");
    });
});

test("role prefix is applied after the block list, not the environment prefix", async () => {
    await withSite({
        PREFIX: "zz",
        USER_ROLES: [{ role: "member", prefix: "ad", domains: [DOMAIN] }],
    }, async ({ mf, db }) => {
        await setBlockList(db, ["admin"]);
        await db.prepare(
            "INSERT INTO user_roles (user_id, role_text) VALUES (?, ?)"
        ).bind(7, "member").run();
        const userToken = await signUserToken(7);
        const created = await createAddress(mf, { name: "min", userToken });
        const credential = mailboxCredential(created.body);
        const mail = await deliverAndRead(mf, "admin@example.com", credential);
        const names = await addressNames(db);
        assert.equal(names.includes("zzmin@example.com"), false, names.join(","));
        assertNotOwned(created, names, "admin@example.com", mail);
    });
});

test("telegram address creation applies the environment prefix after its block-list check", async () => {
    await withSite({
        PREFIX: "ad",
        TELEGRAM_BOT_TOKEN,
    }, async ({ mf, db }) => {
        await setBlockList(db, ["admin"]);
        const initData = await telegramInitData(42);
        const response = await mf.dispatchFetch("https://worker.test/telegram/new_address", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ initData, address: `min@${DOMAIN}` }),
        });
        const text = await response.text();
        let body = null;
        try {
            body = JSON.parse(text);
        } catch {
            body = text;
        }
        const names = await addressNames(db);
        assertNotOwned({ status: response.status, body }, names, "admin@example.com");
    });
});

test("a block keyword that differs only by case does not stop the lowercase mailbox", async () => {
    await withSite({ PREFIX: "" }, async ({ mf, db }) => {
        await setBlockList(db, ["Admin"]);
        const created = await createAddress(mf, { name: "admin" });
        const credential = mailboxCredential(created.body);
        const mail = await deliverAndRead(mf, "admin@example.com", credential);
        const names = await addressNames(db);
        assertNotOwned(created, names, "admin@example.com", mail);
    });
});

test("a prefix whose letters differ in case still forms a blocked keyword", async () => {
    await withSite({ PREFIX: "AD" }, async ({ mf, db }) => {
        await setBlockList(db, ["admin"]);
        const created = await createAddress(mf, { name: "min" });
        const credential = mailboxCredential(created.body);
        const mail = await deliverAndRead(mf, "ADmin@example.com", credential);
        const names = await addressNames(db);
        assertNotOwned(created, names, "ADmin@example.com", mail);
    });
});

test("when the name regex keeps letter case, a case-only local part is rejected", async () => {
    await withSite({
        PREFIX: "",
        ADDRESS_REGEX: "[^a-zA-Z0-9]",
    }, async ({ mf, db }) => {
        await setBlockList(db, ["admin"]);
        const created = await createAddress(mf, { name: "Admin" });
        const credential = mailboxCredential(created.body);
        const mail = await deliverAndRead(mf, "Admin@example.com", credential);
        const names = await addressNames(db);
        assertNotOwned(created, names, "Admin@example.com", mail);
    });
});

test("an unprefixed name that already contains a blocked keyword is rejected", async () => {
    await withSite({ PREFIX: "ad" }, async ({ mf, db }) => {
        await setBlockList(db, ["admin"]);
        const created = await createAddress(mf, { name: "admin" });
        const names = await addressNames(db);
        assert.equal(names.includes("adadmin@example.com"), false);
        assert.equal(names.includes("admin@example.com"), false);
        assert.equal(created.status, 400);
    });
});

test("a name that does not form a blocked keyword is created and can receive mail", async () => {
    await withSite({ PREFIX: "ad" }, async ({ mf, db }) => {
        await setBlockList(db, ["admin"]);
        const created = await createAddress(mf, { name: "hello" });
        assert.equal(created.status, 200);
        assert.equal(created.body.address, "adhello@example.com");
        const mail = await deliverAndRead(mf, "adhello@example.com", created.body.jwt);
        assert.equal(mail.readable, true);
    });
});

test("the default name sanitizer strips a case-only request before it is stored", async () => {
    await withSite({ PREFIX: "" }, async ({ mf, db }) => {
        await setBlockList(db, ["admin"]);
        const created = await createAddress(mf, { name: "Admin" });
        const names = await addressNames(db);
        assert.equal(names.includes("Admin@example.com"), false);
        assert.equal(names.includes("admin@example.com"), false);
        if (created.status === 200) {
            assert.equal(created.body.address, "dmin@example.com");
            const mail = await deliverAndRead(mf, "Admin@example.com", created.body.jwt);
            assert.equal(mail.readable, false);
            const lower = await deliverAndRead(mf, "admin@example.com", created.body.jwt);
            assert.equal(lower.readable, false);
        }
    });
});
