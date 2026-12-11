/**
 * Account pre-hijack: unverified registration stores a caller-chosen password,
 * and the OAuth callback later links that same email without removing it.
 *
 * These tests fail while that password can still sign in after OAuth.
 * They pass once a verified provider login no longer leaves that password
 * usable, including when unverified registration is refused instead.
 *
 * Run from worker/:
 *   node --test tests/oauth_preserved_password.test.mjs
 */
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { pathToFileURL, fileURLToPath } from "node:url";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";

const workerRoot = fileURLToPath(new URL("..", import.meta.url));
const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const pnpmDir = path.join(workerRoot, "node_modules/.pnpm");
const esbuildDir = readdirSync(pnpmDir).find((name) => name.startsWith("esbuild@"));
const esbuild = createRequire(
    path.join(pnpmDir, esbuildDir, "node_modules/esbuild/package.json"),
)("esbuild");

const PLACEHOLDER_PASSWORD = "placeholder-password";
const PLACEHOLDER_JWT_SECRET = "placeholder-jwt-secret";
const PLACEHOLDER_CLIENT_ID = "placeholder-oauth-client-id";
const PLACEHOLDER_CLIENT_SECRET = "placeholder-oauth-client-secret";
const PLACEHOLDER_AUTH_CODE = "placeholder-authorization-code";
const PLACEHOLDER_ACCESS_TOKEN = "placeholder-access-token";
const MAIL_MARKER = "mailbox-private-marker";
const VICTIM_EMAIL = "victim@example.test";

const schemaSql = readFileSync(path.join(repoRoot, "db/schema.sql"), "utf8");

function createD1(db) {
    return {
        prepare(sql) {
            return {
                bind(...params) {
                    return {
                        async run() {
                            const info = db.prepare(sql).run(...params);
                            return {
                                success: true,
                                meta: {
                                    changes: info.changes,
                                    last_row_id: info.lastInsertRowid,
                                },
                            };
                        },
                        async first(column) {
                            const row = db.prepare(sql).get(...params);
                            if (row == null) {
                                return null;
                            }
                            if (column === undefined) {
                                return row;
                            }
                            return Object.prototype.hasOwnProperty.call(row, column) ? row[column] : null;
                        },
                        async all() {
                            return {
                                success: true,
                                results: db.prepare(sql).all(...params),
                            };
                        },
                    };
                },
            };
        },
    };
}

async function bundleWorker() {
    const dir = mkdtempSync(path.join(tmpdir(), "oauth-prehijack-"));
    const outfile = path.join(dir, "worker.mjs");
    await esbuild.build({
        entryPoints: [path.join(workerRoot, "src/worker.ts")],
        bundle: true,
        format: "esm",
        platform: "node",
        outfile,
        logLevel: "warning",
        // Keep dynamic import("jsonpath-plus") inside the bundle so the
        // OAuth email JSONPath branch runs the library the worker ships.
        supported: { "dynamic-import": false },
        banner: {
            js: "import { createRequire as __createRequire } from 'node:module'; const require = __createRequire(import.meta.url);",
        },
        plugins: [{
            // worker-mailer and the send-mail helper import Cloudflare-only
            // modules at load time. Register, OAuth, login, bind, and mail
            // read do not call them. The stubs exist so that module graph
            // can load; they throw if something on this path actually uses them.
            name: "cloudflare-module-stubs",
            setup(build) {
                build.onResolve({ filter: /^cloudflare:/ }, (args) => ({
                    path: args.path,
                    namespace: "cloudflare-stub",
                }));
                build.onLoad({ filter: /.*/, namespace: "cloudflare-stub" }, () => ({
                    contents: [
                        "export class EmailMessage {",
                        "  constructor() { throw new Error('cloudflare:email is not used by this test'); }",
                        "}",
                        "export function connect() { throw new Error('cloudflare:sockets is not used by this test'); }",
                        "export default {};",
                    ].join("\n"),
                    loader: "js",
                }));
            },
        }],
    });
    return { dir, outfile };
}

function startIdentityProvider(userInfo) {
    const seen = [];
    const server = createServer((req, res) => {
        const chunks = [];
        req.on("data", (chunk) => chunks.push(chunk));
        req.on("end", () => {
            const body = Buffer.concat(chunks).toString("utf8");
            seen.push({
                url: req.url,
                method: req.method,
                contentType: req.headers["content-type"] || "",
                authorization: req.headers.authorization || "",
                body,
            });
            if (req.url.startsWith("/token")) {
                res.writeHead(200, { "content-type": "application/json" });
                res.end(JSON.stringify({
                    access_token: PLACEHOLDER_ACCESS_TOKEN,
                    token_type: "Bearer",
                }));
                return;
            }
            if (req.url.startsWith("/userinfo")) {
                if (req.headers.authorization !== `Bearer ${PLACEHOLDER_ACCESS_TOKEN}`) {
                    res.writeHead(401);
                    res.end("unauthorized");
                    return;
                }
                res.writeHead(200, { "content-type": "application/json" });
                res.end(JSON.stringify(userInfo));
                return;
            }
            res.writeHead(404);
            res.end("not found");
        });
    });
    return { server, seen };
}

async function listen(server) {
    server.listen(0, "127.0.0.1");
    await new Promise((resolve, reject) => {
        server.once("listening", resolve);
        server.once("error", reject);
    });
    const address = server.address();
    return `http://127.0.0.1:${address.port}`;
}

let workerMod;

test.before(async () => {
    const bundled = await bundleWorker();
    test.after(() => {
        rmSync(bundled.dir, { recursive: true, force: true });
    });
    workerMod = await import(pathToFileURL(bundled.outfile).href);
});

async function call(workerFetch, env, pathname, { method = "GET", json, headers } = {}) {
    const res = await workerFetch(new Request(`http://worker.test${pathname}`, {
        method,
        headers: {
            ...(json ? { "content-type": "application/json" } : {}),
            ...headers,
        },
        body: json === undefined ? undefined : JSON.stringify(json),
    }), env, {
        waitUntil() { },
        passThroughOnException() { },
    });
    const text = await res.text();
    let body = text;
    try {
        body = JSON.parse(text);
    } catch {
        // plain-text error responses stay strings
    }
    return { status: res.status, body, text };
}

async function sessionSeesMarker(workerFetch, env, userJwt) {
    const listed = await call(workerFetch, env, "/user_api/bind_address", {
        headers: { "x-user-token": userJwt },
    });
    const mails = await call(workerFetch, env, "/user_api/mails?limit=20&offset=0", {
        headers: { "x-user-token": userJwt },
    });
    let addressInbox = null;
    const bound = listed.body && Array.isArray(listed.body.results) ? listed.body.results : [];
    if (bound.length > 0) {
        const addressJwt = await call(
            workerFetch,
            env,
            `/user_api/bind_address_jwt/${bound[0].id}`,
            { headers: { "x-user-token": userJwt } },
        );
        if (addressJwt.body && addressJwt.body.jwt) {
            addressInbox = await call(
                workerFetch,
                env,
                "/api/mails?limit=20&offset=0",
                { headers: { authorization: `Bearer ${addressJwt.body.jwt}` } },
            );
        }
    }
    return JSON.stringify({ listed, mails, addressInbox }).includes(MAIL_MARKER);
}

function configure(db, baseUrl, { enableMailVerify, accessTokenFormat, userEmailKey }) {
    const userSettings = {
        enable: true,
        maxAddressCount: 5,
    };
    if (enableMailVerify !== undefined) {
        userSettings.enableMailVerify = enableMailVerify;
    }
    const oauthSettings = [{
        name: "Test IdP",
        clientID: PLACEHOLDER_CLIENT_ID,
        clientSecret: PLACEHOLDER_CLIENT_SECRET,
        authorizationURL: `${baseUrl}/authorize`,
        accessTokenURL: `${baseUrl}/token`,
        accessTokenFormat,
        userInfoURL: `${baseUrl}/userinfo`,
        redirectURL: "http://worker.test/user/oauth2",
        userEmailKey,
        scope: "openid email",
    }];
    db.prepare("INSERT INTO settings (key, value) VALUES (?, ?)").run(
        "user_settings",
        JSON.stringify(userSettings),
    );
    db.prepare("INSERT INTO settings (key, value) VALUES (?, ?)").run(
        "oauth2_settings",
        JSON.stringify(oauthSettings),
    );
}

async function runPrehijack(options) {
    const db = new DatabaseSync(":memory:");
    db.exec(schemaSql);
    const { server, seen } = startIdentityProvider(options.userInfo);
    const baseUrl = await listen(server);
    try {
        configure(db, baseUrl, options);
        const env = {
            DB: createD1(db),
            JWT_SECRET: PLACEHOLDER_JWT_SECRET,
            DOMAINS: ["example.test"],
            DEFAULT_DOMAINS: ["example.test"],
            ENABLE_USER_CREATE_EMAIL: true,
            ENABLE_USER_DELETE_EMAIL: true,
            PREFIX: "",
            DEFAULT_LANG: "en",
        };
        const workerFetch = workerMod.default.fetch;

        const register = await call(workerFetch, env, "/user_api/register", {
            method: "POST",
            json: { email: VICTIM_EMAIL, password: PLACEHOLDER_PASSWORD },
        });

        const oauth = await call(workerFetch, env, "/user_api/oauth2/callback", {
            method: "POST",
            json: { clientID: PLACEHOLDER_CLIENT_ID, code: PLACEHOLDER_AUTH_CODE },
        });
        assert.equal(oauth.status, 200, `OAuth callback failed: ${oauth.status} ${oauth.text}`);
        assert.equal(typeof oauth.body.jwt, "string");

        const tokenCall = seen.find((entry) => entry.url.startsWith("/token"));
        const userInfoCall = seen.find((entry) => entry.url.startsWith("/userinfo"));
        assert.ok(tokenCall, "OAuth callback did not exchange the authorization code");
        assert.ok(tokenCall.body.includes(PLACEHOLDER_AUTH_CODE));
        assert.ok(tokenCall.body.includes(PLACEHOLDER_CLIENT_ID));
        assert.equal(
            tokenCall.contentType.includes("application/json"),
            options.accessTokenFormat === "json",
        );
        assert.ok(userInfoCall, "OAuth callback did not request the identity provider user info");
        assert.equal(userInfoCall.authorization, `Bearer ${PLACEHOLDER_ACCESS_TOKEN}`);

        const created = await call(workerFetch, env, "/api/new_address", {
            method: "POST",
            headers: { "x-user-token": oauth.body.jwt },
            json: { name: "victimbox", domain: "example.test" },
        });
        assert.equal(created.status, 200, `creating a mailbox failed: ${created.status} ${created.text}`);
        assert.equal(typeof created.body.jwt, "string");

        const bound = await call(workerFetch, env, "/user_api/bind_address", {
            method: "POST",
            headers: {
                "x-user-token": oauth.body.jwt,
                authorization: `Bearer ${created.body.jwt}`,
            },
        });
        assert.equal(bound.status, 200, `binding the mailbox failed: ${bound.status} ${bound.text}`);

        await env.DB.prepare(
            "INSERT INTO raw_mails (source, address, raw, message_id) VALUES (?, ?, ?, ?)"
        ).bind(
            "sender@example.test",
            created.body.address,
            MAIL_MARKER,
            "marker-1",
        ).run();

        const victimSeesMail = await sessionSeesMarker(workerFetch, env, oauth.body.jwt);
        assert.equal(victimSeesMail, true, "OAuth session cannot read the mailbox it just bound");

        const login = await call(workerFetch, env, "/user_api/login", {
            method: "POST",
            json: { email: VICTIM_EMAIL, password: PLACEHOLDER_PASSWORD },
        });
        const attackerJwt = login.body && typeof login.body === "object" ? login.body.jwt : undefined;
        const attackerSeesMail = attackerJwt
            ? await sessionSeesMarker(workerFetch, env, attackerJwt)
            : false;
        assert.equal(
            Boolean(attackerJwt),
            false,
            `password from unverified registration still signed in after OAuth (register status ${register.status}, login status ${login.status})`,
        );
        assert.equal(
            attackerSeesMail,
            false,
            `password session can read the mailbox bound after OAuth (register status ${register.status}, login status ${login.status})`,
        );
    } finally {
        server.close();
    }
}

test("form-encoded OAuth login leaves a password set while mail verification is off", async () => {
    await runPrehijack({
        enableMailVerify: false,
        accessTokenFormat: "form",
        userEmailKey: "email",
        userInfo: { email: VICTIM_EMAIL },
    });
});

test("JSONPath OAuth login leaves a password set when mail verification is omitted", async () => {
    await runPrehijack({
        enableMailVerify: undefined,
        accessTokenFormat: "json",
        userEmailKey: "$.profile.email",
        userInfo: { profile: { email: VICTIM_EMAIL } },
    });
});
