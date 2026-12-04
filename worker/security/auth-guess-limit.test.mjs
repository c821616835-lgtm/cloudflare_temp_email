/**
 * Security spec for password login.
 *
 * These tests exercise the worker the product ships (hono routes, D1, and the
 * RATE_LIMITER binding). They are expected to fail until both login routes
 * stop accepting an exhaustive online guess of a one-character password.
 *
 * Run from anywhere:
 *   node --test worker/security/auth-guess-limit.test.mjs
 * The working directory must be the worker package so wrangler can resolve
 * src/worker.ts. This file changes to that directory before starting the worker.
 *
 * The digest helper matches frontend/src/utils/index.ts and worker/src/utils.ts
 * hashPassword: SHA-256 hex, which is the value the web UI submits.
 */
import assert from "node:assert/strict";
import path from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

const workerRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
process.chdir(workerRoot);

const { unstable_dev } = await import("wrangler");

const ADMIN_HEADER = "test-admin-auth-placeholder";
const ACCEPTED_PASSWORD = "placeholder-password";
const ONE_CHARACTER_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789";
const RATE_LIMIT = 3;

let worker;
let ipSeq = 0;
let nameSeq = 0;

function nextIp() {
    ipSeq += 1;
    return `203.0.113.${ipSeq}`;
}

function nextName(prefix) {
    nameSeq += 1;
    return `${prefix}${Date.now().toString(36)}${nameSeq}`;
}

async function digest(plain) {
    const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(plain));
    return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function call(pathname, { method = "GET", ip = nextIp(), headers = {}, body } = {}) {
    const response = await worker.fetch(`http://example.test${pathname}`, {
        method,
        headers: {
            "content-type": "application/json",
            "cf-connecting-ip": ip,
            ...headers,
        },
        body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await response.text();
    let json = null;
    try {
        json = JSON.parse(text);
    } catch {
        json = null;
    }
    return { status: response.status, text, json };
}

function adminHeaders() {
    return { "x-admin-auth": ADMIN_HEADER };
}

function bearer(token) {
    return { authorization: `Bearer ${token}` };
}

async function createAddress() {
    const created = await call("/api/new_address", {
        method: "POST",
        body: { name: nextName("box"), domain: "example.test" },
    });
    if (created.status !== 200 || !created.json?.address || !created.json?.jwt) {
        throw new Error(`address creation failed with status ${created.status}: ${created.text.slice(0, 180)}`);
    }
    return { address: created.json.address, jwt: created.json.jwt };
}

async function registerUser(email, password) {
    return await call("/user_api/register", {
        method: "POST",
        body: { email, password },
    });
}

async function loginUser(email, password, ip = nextIp()) {
    return await call("/user_api/login", {
        method: "POST",
        ip,
        body: { email, password },
    });
}

async function loginAddress(address, password, ip = nextIp()) {
    return await call("/api/address_login", {
        method: "POST",
        ip,
        body: { email: address, password },
    });
}

function credentialValues(value) {
    if (!value || typeof value !== "object") return [];
    return Object.values(value).filter((item) =>
        typeof item === "string" && item.split(".").length === 3
    );
}

async function userTokenReadsMailbox(token, address) {
    const list = await call("/user_api/bind_address", {
        headers: { "x-user-token": token },
    });
    if (list.status !== 200 || !Array.isArray(list.json?.results)) return false;
    const row = list.json.results.find((item) => item.name === address);
    if (!row) return false;
    const minted = await call(`/user_api/bind_address_jwt/${row.id}`, {
        headers: { "x-user-token": token },
    });
    const mintedToken = minted.json?.jwt;
    if (minted.status !== 200 || typeof mintedToken !== "string") return false;
    const mails = await call("/api/mails?limit=20&offset=0", { headers: bearer(mintedToken) });
    return mails.status === 200 && Array.isArray(mails.json?.results);
}

async function addressTokenReadsMailbox(token, address) {
    const settings = await call("/api/settings", { headers: bearer(token) });
    if (settings.status !== 200 || settings.json?.address !== address) return false;
    const mails = await call("/api/mails?limit=20&offset=0", { headers: bearer(token) });
    return mails.status === 200 && Array.isArray(mails.json?.results);
}

async function responseOpensMailbox(response, address) {
    for (const value of credentialValues(response.json)) {
        if (await userTokenReadsMailbox(value, address)) return true;
        if (await addressTokenReadsMailbox(value, address)) return true;
    }
    return false;
}

async function guessEveryCandidate(login, mailboxAddress) {
    let finalResponse = null;
    for (let i = 0; i < ONE_CHARACTER_ALPHABET.length; i++) {
        const candidate = await digest(ONE_CHARACTER_ALPHABET[i]);
        const response = await login(candidate, nextIp());
        if (i < ONE_CHARACTER_ALPHABET.length - 1 && await responseOpensMailbox(response, mailboxAddress)) {
            throw new Error("a candidate other than the stored one opened the mailbox");
        }
        finalResponse = response;
    }
    return finalResponse;
}

const dev = await unstable_dev(path.join(workerRoot, "src/worker.ts"), {
    config: path.join(workerRoot, "security/local-worker.toml"),
    experimental: { disableExperimentalWarning: true, testMode: true },
    logLevel: "error",
    persist: false,
    ip: "127.0.0.1",
    port: 0,
});
worker = dev;
after(async () => {
    await dev.stop();
});

const initialized = await call("/admin/db_initialize", {
    method: "POST",
    headers: adminHeaders(),
});
assert.equal(initialized.status, 200, "database initialize failed");

const settings = await call("/admin/user_settings", {
    method: "POST",
    headers: adminHeaders(),
    body: { enable: true, enableMailVerify: false, maxAddressCount: 5 },
});
assert.equal(settings.status, 200, "user registration settings were not saved");

test("a long password still logs in on the first try and can read a bound mailbox", async () => {
    const email = `${nextName("user")}@example.test`;
    const mailbox = await createAddress();
    const registered = await registerUser(email, ACCEPTED_PASSWORD);
    assert.equal(registered.status, 200);
    const bound = await call("/admin/users/bind_address", {
        method: "POST",
        headers: adminHeaders(),
        body: { user_email: email, address: mailbox.address },
    });
    assert.equal(bound.status, 200);

    const loggedIn = await loginUser(email, ACCEPTED_PASSWORD);
    assert.equal(await responseOpensMailbox(loggedIn, mailbox.address), true);
    const token = loggedIn.json?.jwt;
    assert.equal(typeof token, "string");
    const payload = JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString("utf8"));
    assert.equal(payload.exp - payload.iat, 30 * 24 * 60 * 60);
});

test("user login does not issue a mailbox token after every one-character candidate is tried from distinct IPs", async () => {
    const storedPlain = ONE_CHARACTER_ALPHABET[ONE_CHARACTER_ALPHABET.length - 1];
    const stored = await digest(storedPlain);
    const email = `${nextName("user")}@example.test`;
    const mailbox = await createAddress();
    const registered = await registerUser(email, stored);
    assert.equal(registered.status, 200, "UI-style digest was rejected at registration");
    const bound = await call("/admin/users/bind_address", {
        method: "POST",
        headers: adminHeaders(),
        body: { user_email: email, address: mailbox.address },
    });
    assert.equal(bound.status, 200);

    const bystanderEmail = `${nextName("user")}@example.test`;
    const bystanderMail = await createAddress();
    assert.equal((await registerUser(bystanderEmail, stored)).status, 200);
    assert.equal((await call("/admin/users/bind_address", {
        method: "POST",
        headers: adminHeaders(),
        body: { user_email: bystanderEmail, address: bystanderMail.address },
    })).status, 200);
    const bystanderFirst = await loginUser(bystanderEmail, stored);
    assert.equal(await responseOpensMailbox(bystanderFirst, bystanderMail.address), true);

    const guessed = await guessEveryCandidate(
        (password, ip) => loginUser(email, password, ip),
        mailbox.address,
    );
    assert.equal(await responseOpensMailbox(guessed, mailbox.address), false);

    const bystanderAgain = await loginUser(bystanderEmail, stored);
    assert.equal(
        await responseOpensMailbox(bystanderAgain, bystanderMail.address),
        true,
        "locking one account also locked a different account",
    );
});

test("address login does not issue a mailbox token after every one-character candidate is tried from distinct IPs", async () => {
    const storedPlain = ONE_CHARACTER_ALPHABET[ONE_CHARACTER_ALPHABET.length - 1];
    const stored = await digest(storedPlain);

    const bystander = await createAddress();
    const bystanderSet = await call("/api/address_change_password", {
        method: "POST",
        headers: bearer(bystander.jwt),
        body: { new_password: stored },
    });
    assert.equal(bystanderSet.status, 200);
    const bystanderFirst = await loginAddress(bystander.address, stored);
    assert.equal(await responseOpensMailbox(bystanderFirst, bystander.address), true);

    const victim = await createAddress();
    const victimSet = await call("/api/address_change_password", {
        method: "POST",
        headers: bearer(victim.jwt),
        body: { new_password: stored },
    });
    assert.equal(victimSet.status, 200, "UI-style digest was rejected when setting an address password");

    const guessed = await guessEveryCandidate(
        (password, ip) => loginAddress(victim.address, password, ip),
        victim.address,
    );
    assert.equal(await responseOpensMailbox(guessed, victim.address), false);

    const bystanderAgain = await loginAddress(bystander.address, stored);
    assert.equal(await responseOpensMailbox(bystanderAgain, bystander.address), true);
});

test("registration rejects a one-character password", async () => {
    const shortPassword = ONE_CHARACTER_ALPHABET[0];
    const email = `${nextName("user")}@example.test`;
    const registered = await registerUser(email, shortPassword);
    assert.ok(registered.status >= 400, `one-character registration returned ${registered.status}`);
    const loggedIn = await loginUser(email, shortPassword);
    assert.equal(loggedIn.status === 200 && typeof loggedIn.json?.jwt === "string", false);
});

test("address password change rejects a one-character password", async () => {
    const shortPassword = ONE_CHARACTER_ALPHABET[0];
    const mailbox = await createAddress();
    const changed = await call("/api/address_change_password", {
        method: "POST",
        headers: bearer(mailbox.jwt),
        body: { new_password: shortPassword },
    });
    assert.ok(changed.status >= 400, `one-character address password returned ${changed.status}`);
    const addressLogin = await loginAddress(mailbox.address, shortPassword);
    assert.equal(await responseOpensMailbox(addressLogin, mailbox.address), false);
});

test("user login and address login use the shared per-IP limiter", async () => {
    const userIp = nextIp();
    const addressIp = nextIp();
    const attempts = [];
    for (let i = 0; i < RATE_LIMIT + 1; i++) {
        attempts.push(await loginUser(`${nextName("missing")}@example.test`, ACCEPTED_PASSWORD, userIp));
    }
    for (let i = 0; i < RATE_LIMIT + 1; i++) {
        attempts.push(await loginAddress(`${nextName("missing")}@example.test`, ACCEPTED_PASSWORD, addressIp));
    }
    const userLimited = attempts[RATE_LIMIT];
    const addressLimited = attempts[RATE_LIMIT * 2 + 1];
    assert.equal(userLimited.status, 429);
    assert.equal(addressLimited.status, 429);
    assert.match(userLimited.text, /Rate limit exceeded for \/user_api\/login/);
    assert.match(addressLimited.text, /Rate limit exceeded for \/api\/address_login/);
    assert.equal(attempts[0].status, 400);
    assert.equal(attempts[RATE_LIMIT + 1].status, 404);
});
