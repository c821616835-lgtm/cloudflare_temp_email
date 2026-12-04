/**
 * Spec for the client-supplied password digest.
 *
 * The browser hashes the password with SHA-256 before register, login, and
 * mailbox password change. These tests call the worker over HTTP and require
 * that an empty or one-character secret, raw or as that digest, cannot create
 * a session that reads a mailbox. They fail while that behavior is still
 * accepted.
 *
 * Run from worker/: node --test weak-password-client-hash.test.mjs
 */
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { createRequire } from "node:module";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { realpathSync } from "node:fs";

const workerRoot = fileURLToPath(new URL(".", import.meta.url));
const wranglerPkg = realpathSync(join(workerRoot, "node_modules/wrangler/package.json"));
const require = createRequire(wranglerPkg);
const { Miniflare } = await import(pathToFileURL(require.resolve("miniflare")).href);

const PLACEHOLDER_ADMIN_AUTH = "placeholder-admin-auth";
const PLACEHOLDER_JWT_SECRET = "placeholder-jwt-secret";
const LONG_PLACEHOLDER = "placeholder-password";
const MAIL_MARKER = "mailbox-body-marker";
const DOMAIN = "example.test";

const mfHolder = {
    mf: null,
    dbPath: null,
    base: "http://example.test",
};

function oneCharacterPlaceholders() {
    const values = [];
    for (let code = 33; code <= 126; code += 1) {
        values.push(String.fromCharCode(code));
    }
    for (const code of [0x00a1, 0x00e9, 0x4e00]) {
        values.push(String.fromCharCode(code));
    }
    return values;
}

async function sha256Hex(value) {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function bundleWorker() {
    const dir = mkdtempSync(join(tmpdir(), "weak-password-worker-"));
    const configPath = join(dir, "wrangler.toml");
    writeFileSync(configPath, `
name = "cloudflare_temp_email"
main = "${join(workerRoot, "src/worker.ts")}"
compatibility_date = "2025-04-01"
compatibility_flags = [ "nodejs_compat" ]
`);
    const outdir = join(dir, "dist");
    const result = spawnSync(
        "pnpm",
        ["exec", "wrangler", "deploy", "--dry-run", "--outdir", outdir, "--config", configPath, "--minify"],
        {
            cwd: workerRoot,
            encoding: "utf8",
            env: { ...process.env, WRANGLER_SEND_METRICS: "false" },
        },
    );
    if (result.status !== 0) {
        throw new Error(`worker bundle failed: ${result.stderr || result.stdout}`);
    }
    const scriptPath = join(outdir, "worker.js");
    const source = readFileSync(scriptPath, "utf8")
        .split("\n")
        .filter((line) => !line.includes("sourceMappingURL"))
        .join("\n");
    writeFileSync(scriptPath, source);
    rmSync(join(outdir, "worker.js.map"), { force: true });
    return { dir, scriptDir: outdir, scriptPath };
}

async function startWorker(rootPath) {
    const persist = join(rootPath, "d1");
    if (!mfHolder.previousCwd) {
        mfHolder.previousCwd = process.cwd();
    }
    process.chdir(rootPath);
    const mf = new Miniflare({
        rootPath,
        scriptPath: "worker.js",
        modules: true,
        compatibilityDate: "2025-04-01",
        compatibilityFlags: ["nodejs_compat"],
        d1Databases: { DB: "test-db" },
        d1Persist: persist,
        bindings: {
            JWT_SECRET: PLACEHOLDER_JWT_SECRET,
            ENABLE_USER_CREATE_EMAIL: "true",
            ENABLE_ADDRESS_PASSWORD: "true",
            ENABLE_USER_DELETE_EMAIL: "true",
            ADMIN_PASSWORDS: JSON.stringify([PLACEHOLDER_ADMIN_AUTH]),
            DOMAINS: JSON.stringify([DOMAIN]),
            DEFAULT_DOMAINS: JSON.stringify([DOMAIN]),
            PREFIX: "tmp",
        },
    });
    mfHolder.mf = mf;
    const init = await call("/admin/db_initialize", { method: "POST", admin: true });
    assert.equal(init.status, 200, "database initialization");
    const settings = await call("/admin/user_settings", {
        method: "POST",
        admin: true,
        json: { enable: true, enableMailVerify: false, maxAddressCount: 5 },
    });
    assert.equal(settings.status, 200, "enable account registration");
    const sqliteName = readdirSync(join(persist, "miniflare-D1DatabaseObject")).find((name) => name.endsWith(".sqlite"));
    mfHolder.dbPath = join(persist, "miniflare-D1DatabaseObject", sqliteName);
    mfHolder.rootPath = rootPath;
    return mf;
}

async function pauseForDatabaseWrites(writeFn) {
    await mfHolder.mf.dispose();
    mfHolder.mf = null;
    try {
        writeFn();
    } finally {
        await startWorker(mfHolder.rootPath);
    }
}

async function call(path, { method = "GET", json, headers = {}, admin = false, userToken = null, addressToken = null } = {}) {
    const requestHeaders = { ...headers };
    if (json !== undefined) {
        requestHeaders["content-type"] = "application/json";
    }
    if (admin) {
        requestHeaders["x-admin-auth"] = PLACEHOLDER_ADMIN_AUTH;
    }
    if (userToken) {
        requestHeaders["x-user-token"] = userToken;
    }
    if (addressToken) {
        requestHeaders.authorization = `Bearer ${addressToken}`;
    }
    const response = await mfHolder.mf.dispatchFetch(`${mfHolder.base}${path}`, {
        method,
        headers: requestHeaders,
        body: json === undefined ? undefined : JSON.stringify(json),
    });
    return { status: response.status, text: await response.text() };
}

function sessionToken(text) {
    try {
        const body = JSON.parse(text);
        if (body && typeof body.jwt === "string" && body.jwt.length > 0) {
            return body.jwt;
        }
    } catch {
        return null;
    }
    return null;
}

function sql(statement) {
    return execFileSync("sqlite3", ["-cmd", ".timeout 3000", mfHolder.dbPath, statement], { encoding: "utf8" });
}

function storedPassword(table, columnName, columnValue) {
    if (!/^[A-Za-z0-9@._-]+$/u.test(columnValue)) {
        throw new Error("refusing to query an unexpected identifier");
    }
    return sql(`SELECT password FROM ${table} WHERE ${columnName} = '${columnValue}'`).trim();
}

function insertMailboxBody(address, marker) {
    const messageId = `marker-${marker.length}-${address.length}-${Date.now()}`;
    sql(
        "INSERT INTO raw_mails (source, address, raw, message_id) VALUES ("
        + `'sender@${DOMAIN}', '${address}', '${marker}', '${messageId}');`,
    );
    const id = sql(`SELECT id FROM raw_mails WHERE message_id = '${messageId}'`).trim();
    return { id, messageId };
}

async function addressInboxLeaks(token, marker, mailId) {
    if (!token) {
        return false;
    }
    const list = await call(`/api/mails?limit=20&offset=0`, { addressToken: token });
    const one = await call(`/api/mail/${mailId}`, { addressToken: token });
    return list.text.includes(marker) || one.text.includes(marker);
}

async function userMailboxLeaks(token, marker, address) {
    if (!token) {
        return false;
    }
    const list = await call("/user_api/mails?limit=20&offset=0", { userToken: token });
    const bound = await call("/user_api/bind_address", { userToken: token });
    return list.text.includes(marker) || (bound.text.includes(marker) && bound.text.includes(address));
}

let sequence = 0;
function nextEmail(prefix) {
    sequence += 1;
    return `${prefix}-${sequence}@${DOMAIN}`;
}

test("client-supplied password digests", { timeout: 300000 }, async (t) => {
    const bundled = bundleWorker();
    t.after(async () => {
        if (mfHolder.mf) {
            await mfHolder.mf.dispose();
        }
        if (mfHolder.previousCwd) {
            process.chdir(mfHolder.previousCwd);
        }
        rmSync(bundled.dir, { recursive: true, force: true });
    });
    await startWorker(bundled.scriptDir);

    await t.test("a long placeholder password can register, log in, and read only its mailbox", async () => {
        const email = nextEmail("long");
        const registered = await call("/user_api/register", {
            method: "POST",
            json: { email, password: LONG_PLACEHOLDER },
        });
        assert.equal(registered.status, 200);
        const login = await call("/user_api/login", {
            method: "POST",
            json: { email, password: LONG_PLACEHOLDER },
        });
        const userToken = sessionToken(login.text);
        assert.equal(login.status, 200);
        assert.ok(userToken);
        const created = await call("/api/new_address", {
            method: "POST",
            json: { name: `long${sequence}`, domain: DOMAIN },
        });
        const createdBody = JSON.parse(created.text);
        const bound = await call("/user_api/bind_address", {
            method: "POST",
            userToken,
            addressToken: createdBody.jwt,
            json: {},
        });
        assert.equal(bound.status, 200);
        const { id } = insertMailboxBody(createdBody.address, MAIL_MARKER);
        const readable = await userMailboxLeaks(userToken, MAIL_MARKER, createdBody.address);
        assert.equal(readable, true);
        const other = await call("/user_api/login", {
            method: "POST",
            json: { email: nextEmail("stranger"), password: LONG_PLACEHOLDER },
        });
        assert.equal(other.status >= 400, true);
        assert.equal(await addressInboxLeaks(sessionToken(other.text), MAIL_MARKER, id), false);
    });

    await t.test("registration rejects an empty digest and every one-character secret", async () => {
        const secrets = ["", ...oneCharacterPlaceholders()];
        let accepted = 0;
        for (const secret of secrets) {
            const passwords = secret === "" ? [await sha256Hex("")] : [secret, await sha256Hex(secret)];
            for (const password of passwords) {
                const email = nextEmail("one");
                const result = await call("/user_api/register", {
                    method: "POST",
                    json: { email, password },
                });
                const login = result.status < 400
                    ? await call("/user_api/login", {
                        method: "POST",
                        json: { email, password },
                    })
                    : null;
                if (result.status < 400 || sessionToken(result.text) || (login && (login.status < 400 || sessionToken(login.text)))) {
                    accepted += 1;
                }
            }
        }
        if (accepted > 0) {
            throw new Error(`registration accepted ${accepted} empty or one-character secrets`);
        }
    });

    await t.test("mailbox password change rejects an empty or one-character digest without replacing the stored secret", async () => {
        const secrets = ["", ...oneCharacterPlaceholders()];
        const owners = [];
        for (const secret of secrets) {
            sequence += 1;
            const created = await call("/api/new_address", {
                method: "POST",
                json: { name: `box${sequence}`, domain: DOMAIN },
            });
            if (created.status !== 200) {
                throw new Error(`create address failed with status ${created.status}`);
            }
            const createdBody = JSON.parse(created.text);
            owners.push({
                secret,
                address: createdBody.address,
                jwt: createdBody.jwt,
                before: storedPassword("address", "name", createdBody.address),
            });
        }
        await pauseForDatabaseWrites(() => {
            for (const owner of owners) {
                owner.mailId = insertMailboxBody(owner.address, MAIL_MARKER).id;
            }
        });
        let accepted = 0;
        let readable = 0;
        for (const owner of owners) {
            const submitted = await sha256Hex(owner.secret);
            const rawAttempt = await call("/api/address_change_password", {
                method: "POST",
                addressToken: owner.jwt,
                json: { new_password: owner.secret },
            });
            const digestAttempt = await call("/api/address_change_password", {
                method: "POST",
                addressToken: owner.jwt,
                json: { new_password: submitted },
            });
            const after = storedPassword("address", "name", owner.address);
            const login = await call("/api/address_login", {
                method: "POST",
                json: { email: owner.address, password: submitted },
            });
            const token = sessionToken(login.text);
            const leaked = await addressInboxLeaks(token, MAIL_MARKER, owner.mailId);
            if (leaked) {
                readable += 1;
            }
            if (
                rawAttempt.status < 400
                || digestAttempt.status < 400
                || after !== owner.before
                || login.status < 400
                || token
                || leaked
            ) {
                accepted += 1;
            }
        }
        if (accepted > 0) {
            throw new Error(`mailbox password change accepted ${accepted} empty or one-character secrets and ${readable} inboxes were readable`);
        }
    });

    await t.test("admin user create and reset reject empty and one-character digests, and public login cannot read mail", async () => {
        const secrets = ["", ...oneCharacterPlaceholders()];
        let accepted = 0;
        for (const secret of secrets) {
            const digest = secret === "" ? await sha256Hex("") : await sha256Hex(secret);
            const email = nextEmail("admin-create");
            const created = await call("/admin/users", {
                method: "POST",
                admin: true,
                json: { email, password: digest },
            });
            const createdToken = sessionToken(created.text);
            const loginAfterCreate = await call("/user_api/login", {
                method: "POST",
                json: { email, password: digest },
            });
            if (created.status < 400 || createdToken || loginAfterCreate.status < 400 || sessionToken(loginAfterCreate.text)) {
                accepted += 1;
            }

            const strongEmail = nextEmail("admin-reset");
            const strong = await call("/admin/users", {
                method: "POST",
                admin: true,
                json: { email: strongEmail, password: LONG_PLACEHOLDER },
            });
            assert.equal(strong.status, 200);
            const before = storedPassword("users", "user_email", strongEmail);
            const userId = sql(`SELECT id FROM users WHERE user_email = '${strongEmail}'`).trim();
            const reset = await call(`/admin/users/${userId}/reset_password`, {
                method: "POST",
                admin: true,
                json: { password: digest },
            });
            const after = storedPassword("users", "user_email", strongEmail);
            const loginAfterReset = await call("/user_api/login", {
                method: "POST",
                json: { email: strongEmail, password: digest },
            });
            if (reset.status < 400 || after !== before || loginAfterReset.status < 400 || sessionToken(loginAfterReset.text)) {
                accepted += 1;
            }
        }
        if (accepted > 0) {
            throw new Error(`admin user password operations accepted ${accepted} weak digests`);
        }
    });

    await t.test("admin mailbox reset rejects a one-character original password and does not open the inbox", async () => {
        const secrets = oneCharacterPlaceholders();
        const owners = [];
        for (const secret of secrets) {
            sequence += 1;
            const created = await call("/api/new_address", {
                method: "POST",
                json: { name: `adminbox${sequence}`, domain: DOMAIN },
            });
            if (created.status !== 200) {
                throw new Error(`create address failed with status ${created.status}`);
            }
            const createdBody = JSON.parse(created.text);
            owners.push({
                secret,
                address: createdBody.address,
                before: storedPassword("address", "name", createdBody.address),
                addressId: sql(`SELECT id FROM address WHERE name = '${createdBody.address}'`).trim(),
            });
        }
        await pauseForDatabaseWrites(() => {
            for (const owner of owners) {
                owner.mailId = insertMailboxBody(owner.address, MAIL_MARKER).id;
            }
        });
        let accepted = 0;
        let readable = 0;
        for (const owner of owners) {
            const reset = await call(`/admin/address/${owner.addressId}/reset_password`, {
                method: "POST",
                admin: true,
                json: { password: owner.secret },
            });
            const after = storedPassword("address", "name", owner.address);
            const login = await call("/api/address_login", {
                method: "POST",
                json: { email: owner.address, password: await sha256Hex(owner.secret) },
            });
            const token = sessionToken(login.text);
            const leaked = await addressInboxLeaks(token, MAIL_MARKER, owner.mailId);
            if (leaked) {
                readable += 1;
            }
            if (reset.status < 400 || after !== owner.before || login.status < 400 || token || leaked) {
                accepted += 1;
            }
        }
        if (accepted > 0) {
            throw new Error(`admin mailbox reset accepted ${accepted} one-character passwords and ${readable} inboxes were readable`);
        }
    });

    await t.test("login rejects an already stored empty or one-character digest and does not read mail", async () => {
        const cases = [
            { name: "empty", secret: "" },
            ...oneCharacterPlaceholders().map((secret, index) => ({ name: `one-${index}`, secret })),
        ];
        const rows = [];
        for (const item of cases) {
            const email = nextEmail(`stored-${item.name}`);
            const digest = await sha256Hex(item.secret);
            assert.match(digest, /^[0-9a-f]{64}$/u);
            rows.push({ email, digest, address: `stored${sequence}@${DOMAIN}` });
        }
        await pauseForDatabaseWrites(() => {
            for (const row of rows) {
                sql(
                    "INSERT INTO users (user_email, password, user_info) VALUES ("
                    + `'${row.email}', '${row.digest}', '{}');`,
                );
                const userId = sql(`SELECT id FROM users WHERE user_email = '${row.email}'`).trim();
                sql(`INSERT INTO address (name) VALUES ('${row.address}');`);
                const addressId = sql(`SELECT id FROM address WHERE name = '${row.address}'`).trim();
                sql(`INSERT INTO users_address (user_id, address_id) VALUES (${userId}, ${addressId});`);
                insertMailboxBody(row.address, MAIL_MARKER);
            }
        });
        let accepted = 0;
        let readable = 0;
        for (const row of rows) {
            const login = await call("/user_api/login", {
                method: "POST",
                json: { email: row.email, password: row.digest },
            });
            const token = sessionToken(login.text);
            const leaked = await userMailboxLeaks(token, MAIL_MARKER, row.address);
            if (leaked) {
                readable += 1;
            }
            if (login.status < 400 || token || leaked) {
                accepted += 1;
            }
        }
        if (accepted > 0) {
            throw new Error(`stored weak digests opened ${accepted} account sessions and ${readable} mailboxes were readable`);
        }
    });

    await t.test("address login rejects an already stored empty or one-character digest and does not read the inbox", async () => {
        const secrets = ["", ...oneCharacterPlaceholders()];
        const rows = [];
        for (const [index, secret] of secrets.entries()) {
            sequence += 1;
            rows.push({
                digest: await sha256Hex(secret),
                address: `preset${sequence}x${index}@${DOMAIN}`,
            });
        }
        await pauseForDatabaseWrites(() => {
            for (const row of rows) {
                sql(`INSERT INTO address (name, password) VALUES ('${row.address}', '${row.digest}');`);
                row.mailId = insertMailboxBody(row.address, MAIL_MARKER).id;
            }
        });
        let accepted = 0;
        let readable = 0;
        for (const row of rows) {
            const login = await call("/api/address_login", {
                method: "POST",
                json: { email: row.address, password: row.digest },
            });
            const token = sessionToken(login.text);
            const leaked = await addressInboxLeaks(token, MAIL_MARKER, row.mailId);
            if (leaked) {
                readable += 1;
            }
            if (login.status < 400 || token || leaked) {
                accepted += 1;
            }
        }
        if (accepted > 0) {
            throw new Error(`stored mailbox digests opened ${accepted} inbox sessions and ${readable} inboxes were readable`);
        }
    });
});
