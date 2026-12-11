import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Jwt } from "hono/utils/jwt";
import { Miniflare, createFetchMock } from "miniflare";

const enSource = fs.readFileSync(new URL("../src/i18n/en.ts", import.meta.url), "utf8");
function localeMessage(name) {
    const match = enSource.match(new RegExp(`${name}: "([^"]*)"`));
    if (!match) {
        throw new Error(`missing locale message ${name}`);
    }
    return match[1];
}

export const SITE_PASSWORD = "SITE_PASSWORD_PLACEHOLDER";
export const WRONG_SITE_PASSWORD = "WRONG_SITE_PASSWORD_PLACEHOLDER";
export const JWT_SECRET = "JWT_SECRET_PLACEHOLDER";
export const ACCOUNT_PASSWORD = "ACCOUNT_PASSWORD_PLACEHOLDER";
export const OTHER_ACCOUNT_PASSWORD = "OTHER_ACCOUNT_PASSWORD_PLACEHOLDER";
export const VICTIM_EMAIL = "victim@example.test";
export const OTHER_EMAIL = "other@example.test";
export const NEW_USER_EMAIL = "new-user@example.test";
export const VICTIM_ADDRESS = "victim-box@example.test";
export const OTHER_ADDRESS = "other-box@example.test";
export const FREE_ADDRESS = "free-box@example.test";
export const VICTIM_RAW = "RAW_MESSAGE_MARKER_VICTIM";
export const OTHER_RAW = "RAW_MESSAGE_MARKER_OTHER";
export const PASSKEY_ID = "passkey-id-placeholder";
export const OAUTH_CLIENT_ID = "oauth-client-id-placeholder";
export const OAUTH_CLIENT_SECRET = "OAUTH_CLIENT_SECRET_PLACEHOLDER";
export const OAUTH_USER_EMAIL = "oauth-user@example.test";
export const SITE_PASSWORD_MSG = localeMessage("CustomAuthPasswordMsg");
export const INVALID_ADDRESS_CREDENTIAL_MSG = localeMessage("InvalidAddressCredentialMsg");

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const SCHEMA_STATEMENTS = [
    "CREATE TABLE IF NOT EXISTS raw_mails (id INTEGER PRIMARY KEY, message_id TEXT, source TEXT, address TEXT, raw TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS sendbox (id INTEGER PRIMARY KEY, address TEXT, raw TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS address (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, password TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, user_email TEXT UNIQUE NOT NULL, password TEXT NOT NULL, user_info TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS users_address (id INTEGER PRIMARY KEY, user_id INTEGER, address_id INTEGER UNIQUE, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS user_roles (id INTEGER PRIMARY KEY, user_id INTEGER UNIQUE NOT NULL, role_text TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS user_passkeys (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, passkey_name TEXT NOT NULL, passkey_id TEXT NOT NULL, passkey TEXT NOT NULL, counter INTEGER DEFAULT 0, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)",
];

let bundledScript;

function bundleWorker() {
    if (bundledScript) {
        return bundledScript;
    }
    const outdir = fs.mkdtempSync(path.join(os.tmpdir(), "site-password-bundle-"));
    execFileSync("pnpm", [
        "exec", "wrangler", "deploy",
        "--dry-run",
        "--outdir", outdir,
        "--minify", "false",
        "--config", "test/wrangler.bundle.toml",
    ], {
        cwd: ROOT,
        stdio: "inherit",
    });
    bundledScript = fs.readFileSync(path.join(outdir, "worker.js"), "utf8");
    return bundledScript;
}

export async function startWorker(name, passwords) {
    const script = bundleWorker();
    const oauthCalls = [];
    const fetchMock = createFetchMock();
    fetchMock.disableNetConnect();
    const oauth = fetchMock.get("https://oauth.invalid");
    oauth.intercept({ path: "/token", method: "POST" }).reply(200, () => {
        oauthCalls.push("https://oauth.invalid/token");
        return JSON.stringify({
            access_token: "access-token-placeholder",
            token_type: "Bearer",
        });
    }).persist();
    oauth.intercept({ path: "/userinfo", method: "GET" }).reply(200, () => {
        oauthCalls.push("https://oauth.invalid/userinfo");
        return JSON.stringify({ email: OAUTH_USER_EMAIL });
    }).persist();

    const bindings = {
        JWT_SECRET,
        DOMAINS: JSON.stringify(["example.test"]),
        DEFAULT_DOMAINS: JSON.stringify(["example.test"]),
        PREFIX: "tmp",
        ENABLE_USER_CREATE_EMAIL: "true",
        ENABLE_USER_DELETE_EMAIL: "true",
    };
    if (passwords) {
        bindings.PASSWORDS = JSON.stringify(passwords);
    }

    const mf = new Miniflare({
        name,
        modules: true,
        script,
        compatibilityDate: "2025-04-01",
        compatibilityFlags: ["nodejs_compat"],
        d1Databases: { DB: `${name}-db` },
        bindings,
        fetchMock,
    });
    const db = await mf.getD1Database("DB");
    return { mf, db, oauthCalls };
}

let current;

export function useWorker(worker) {
    current = worker;
}

function database() {
    return current.db;
}

async function run(sql, values = []) {
    await database().prepare(sql).bind(...values).run();
}

export async function resetDatabase() {
    current.oauthCalls.length = 0;
    for (const statement of SCHEMA_STATEMENTS) {
        await run(statement);
    }
    for (const table of ["raw_mails", "sendbox", "users_address", "user_passkeys", "user_roles", "address", "users", "settings"]) {
        await run(`DELETE FROM ${table}`);
    }
}

async function scalar(sql, values, column) {
    const row = await database().prepare(sql).bind(...values).first(column);
    return row ?? null;
}

async function insertReturningId(insertSql, values, selectSql, selectValues) {
    await run(insertSql, values);
    const id = await scalar(selectSql, selectValues, "id");
    if (id == null) {
        throw new Error(`insert failed: ${insertSql}`);
    }
    return id;
}

export async function seedAccounts() {
    await database().prepare(
        `INSERT INTO settings (key, value) VALUES (?, ?)`
    ).bind("user_settings", JSON.stringify({ enable: true, maxAddressCount: 5 })).run();
    await database().prepare(
        `INSERT INTO settings (key, value) VALUES (?, ?)`
    ).bind("oauth2_settings", JSON.stringify([{
        name: "Example",
        clientID: OAUTH_CLIENT_ID,
        clientSecret: OAUTH_CLIENT_SECRET,
        authorizationURL: "https://oauth.invalid/authorize",
        accessTokenURL: "https://oauth.invalid/token",
        accessTokenFormat: "json",
        userInfoURL: "https://oauth.invalid/userinfo",
        redirectURL: "https://example.test/user/oauth2",
        userEmailKey: "email",
        scope: "email",
    }])).run();

    const victimId = await insertReturningId(
        `INSERT INTO users (user_email, password) VALUES (?, ?)`,
        [VICTIM_EMAIL, ACCOUNT_PASSWORD],
        `SELECT id FROM users WHERE user_email = ?`,
        [VICTIM_EMAIL]
    );
    const otherId = await insertReturningId(
        `INSERT INTO users (user_email, password) VALUES (?, ?)`,
        [OTHER_EMAIL, OTHER_ACCOUNT_PASSWORD],
        `SELECT id FROM users WHERE user_email = ?`,
        [OTHER_EMAIL]
    );
    const victimAddressId = await insertReturningId(
        `INSERT INTO address (name, updated_at) VALUES (?, ?)`,
        [VICTIM_ADDRESS, "2000-01-01 00:00:00"],
        `SELECT id FROM address WHERE name = ?`,
        [VICTIM_ADDRESS]
    );
    const otherAddressId = await insertReturningId(
        `INSERT INTO address (name, updated_at) VALUES (?, ?)`,
        [OTHER_ADDRESS, "2000-01-01 00:00:00"],
        `SELECT id FROM address WHERE name = ?`,
        [OTHER_ADDRESS]
    );
    const freeAddressId = await insertReturningId(
        `INSERT INTO address (name) VALUES (?)`,
        [FREE_ADDRESS],
        `SELECT id FROM address WHERE name = ?`,
        [FREE_ADDRESS]
    );
    await database().prepare(
        `INSERT INTO users_address (user_id, address_id) VALUES (?, ?)`
    ).bind(victimId, victimAddressId).run();
    await database().prepare(
        `INSERT INTO users_address (user_id, address_id) VALUES (?, ?)`
    ).bind(otherId, otherAddressId).run();
    const mailId = await insertReturningId(
        `INSERT INTO raw_mails (message_id, source, address, raw) VALUES (?, ?, ?, ?)`,
        ["victim-message", "sender@example.test", VICTIM_ADDRESS, VICTIM_RAW],
        `SELECT id FROM raw_mails WHERE message_id = ?`,
        ["victim-message"]
    );
    await insertReturningId(
        `INSERT INTO raw_mails (message_id, source, address, raw) VALUES (?, ?, ?, ?)`,
        ["other-message", "sender@example.test", OTHER_ADDRESS, OTHER_RAW],
        `SELECT id FROM raw_mails WHERE message_id = ?`,
        ["other-message"]
    );
    await database().prepare(
        `INSERT INTO user_passkeys (user_id, passkey_name, passkey_id, passkey, counter) VALUES (?, ?, ?, ?, ?)`
    ).bind(victimId, "original-name", PASSKEY_ID, "{}", 1).run();

    const login = await call("/user_api/login", {
        method: "POST",
        sitePassword: SITE_PASSWORD,
        body: { email: VICTIM_EMAIL, password: ACCOUNT_PASSWORD },
    });
    const loginBody = await login.json();
    if (!loginBody.jwt) {
        throw new Error(`expected a signed-in token when the site password is supplied, got ${login.status} ${JSON.stringify(loginBody)}`);
    }
    return {
        victimId,
        otherId,
        victimAddressId,
        otherAddressId,
        freeAddressId,
        mailId,
        victimToken: loginBody.jwt,
    };
}

export async function call(requestPath, options = {}) {
    const headers = new Headers();
    headers.set("content-type", "application/json");
    headers.set("x-lang", "en");
    if (options.token) {
        headers.set("x-user-token", options.token);
    }
    if (options.sitePassword !== undefined) {
        headers.set("x-custom-auth", options.sitePassword);
    }
    if (options.authorization) {
        headers.set("authorization", options.authorization);
    }
    return current.mf.dispatchFetch(`https://example.test${requestPath}`, {
        method: options.method ?? (options.body === undefined ? "GET" : "POST"),
        headers,
        body: options.body === undefined ? undefined : JSON.stringify(options.body),
    });
}

export async function expectRejectedForSitePassword(response) {
    const text = await response.text();
    assert.equal(response.status, 401);
    assert.equal(text, SITE_PASSWORD_MSG);
}

export async function userCount(email) {
    return await scalar(
        `SELECT COUNT(*) AS count FROM users WHERE user_email = ?`,
        [email],
        "count"
    ) ?? 0;
}

export async function mailRaw(id) {
    return scalar(`SELECT raw FROM raw_mails WHERE id = ?`, [id], "raw");
}

export async function addressUpdatedAt(id) {
    return scalar(`SELECT updated_at FROM address WHERE id = ?`, [id], "updated_at");
}

export async function bindingUser(addressId) {
    return scalar(
        `SELECT user_id FROM users_address WHERE address_id = ?`,
        [addressId],
        "user_id"
    );
}

export async function passkeyName(passkeyId) {
    return scalar(
        `SELECT passkey_name FROM user_passkeys WHERE passkey_id = ?`,
        [passkeyId],
        "passkey_name"
    );
}

export async function passkeyCount() {
    return await scalar(`SELECT COUNT(*) AS count FROM user_passkeys`, [], "count") ?? 0;
}

export function oauthCalls() {
    return [...current.oauthCalls];
}

export async function addressJwt(address, addressId) {
    return Jwt.sign({
        address,
        address_id: addressId,
    }, JWT_SECRET, "HS256");
}
