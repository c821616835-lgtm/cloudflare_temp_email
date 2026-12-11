/**
 * Mailbox tokens must stop working after the mailbox password changes.
 *
 * These tests exercise the worker fetch handler (bundled from src/) against
 * the local D1 and KV bindings. They fail while a previously signed mailbox
 * token can still read, send, or delete mail after a password change or an
 * admin password reset. They pass once those tokens are rejected and a token
 * issued after the change still works.
 *
 * Run from worker/:
 *   node --test tests/mailbox_token_revocation.test.mjs
 */
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { readdirSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, beforeEach, describe, it } from "node:test";

import { getPlatformProxy } from "wrangler";

const workerDir = path.resolve(import.meta.dirname, "..");
const esbuildPackage = readdirSync(path.join(workerDir, "node_modules", ".pnpm"))
    .filter((name) => name.startsWith("esbuild@"))
    .map((name) => path.join(workerDir, "node_modules", ".pnpm", name, "node_modules", "esbuild", "package.json"))
    .find((candidate) => {
        try {
            return createRequire(candidate);
        } catch {
            return false;
        }
    });
const esbuild = createRequire(esbuildPackage)("esbuild");

const PLACEHOLDER_PASSWORD = "placeholder-mailbox-password";
const PLACEHOLDER_NEXT_PASSWORD = "placeholder-mailbox-password-next";
const PLACEHOLDER_ADMIN_PASSWORD = "placeholder-admin-reset-password";
const PLACEHOLDER_USER_PASSWORD = "placeholder-user-password";
const PLACEHOLDER_ADMIN_AUTH = "placeholder-admin-auth";
const PLACEHOLDER_BOT_TOKEN = "placeholder-telegram-bot-token";
const MAIL_MARKER = "mailbox-verification-body";
const DOMAIN = "example.test";

const configPath = path.join(workerDir, "tests", "mailbox-token-revocation.toml");

let proxy;
let worker;
let bundleDir;
let seq = 0;
let failures = [];

function rejectMessage(operation, status, text) {
    const leaked = text.includes(MAIL_MARKER);
    return `${operation} accepted a mailbox token issued before the password change (status ${status}, mail marker present: ${leaked})`;
}

async function api(pathname, { method = "GET", token, admin = false, userToken, json } = {}) {
    const headers = new Headers();
    if (json !== undefined) {
        headers.set("content-type", "application/json");
    }
    if (token) {
        headers.set("authorization", `Bearer ${token}`);
    }
    if (admin) {
        headers.set("x-admin-auth", PLACEHOLDER_ADMIN_AUTH);
    }
    if (userToken) {
        headers.set("x-user-token", userToken);
    }
    const response = await worker.fetch(new Request(`http://mailbox.test${pathname}`, {
        method,
        headers,
        body: json !== undefined ? JSON.stringify(json) : undefined,
    }), proxy.env, proxy.ctx);
    const text = await response.text();
    return { status: response.status, text };
}

async function createMailbox() {
    seq += 1;
    const name = `box${seq}${Date.now().toString(36)}`;
    const created = await api("/api/new_address", {
        method: "POST",
        json: { name, domain: DOMAIN },
    });
    assert.equal(created.status, 200, `create address failed: ${created.status} ${created.text.slice(0, 180)}`);
    const body = JSON.parse(created.text);
    assert.equal(typeof body.jwt, "string");
    assert.equal(typeof body.address, "string");
    const raw = `Subject: verification\r\n\r\n${MAIL_MARKER}`;
    const inserted = await proxy.env.DB.prepare(
        `INSERT INTO raw_mails (source, address, raw, message_id) VALUES (?, ?, ?, ?)`
    ).bind("sender@example.test", body.address, raw, `mid-${name}`).run();
    assert.equal(inserted.success, true);
    const mailId = await proxy.env.DB.prepare(
        `SELECT id FROM raw_mails WHERE address = ?`
    ).bind(body.address).first("id");
    const addressId = await proxy.env.DB.prepare(
        `SELECT id FROM address WHERE name = ?`
    ).bind(body.address).first("id");
    assert.ok(mailId);
    assert.ok(addressId);
    return {
        jwt: body.jwt,
        address: body.address,
        mailId,
        addressId,
    };
}

async function changePassword(token, password) {
    const changed = await api("/api/address_change_password", {
        method: "POST",
        token,
        json: { new_password: password },
    });
    assert.equal(changed.status, 200, `password change failed: ${changed.status} ${changed.text.slice(0, 180)}`);
}

async function login(email, password) {
    return api("/api/address_login", {
        method: "POST",
        json: { email, password },
    });
}

async function listMails(token) {
    return api("/api/mails?limit=10&offset=0", { token });
}

async function assertTokenReadsMail(token, operation) {
    const listed = await listMails(token);
    assert.equal(listed.status, 200, `${operation} could not list mail: ${listed.status} ${listed.text.slice(0, 180)}`);
    assert.equal(listed.text.includes(MAIL_MARKER), true, `${operation} did not return this mailbox's message`);
}

async function assertRevoked(token, operation, request) {
    const response = await api(request.path, {
        method: request.method,
        token,
        json: request.json,
    });
    if (response.status !== 401 || response.text.includes(MAIL_MARKER)) {
        failures.push(rejectMessage(operation, response.status, response.text));
    }
    return response;
}

function finish() {
    assert.deepEqual(failures, []);
}

async function mailStillPresent(address) {
    const raw = await proxy.env.DB.prepare(
        `SELECT raw FROM raw_mails WHERE address = ?`
    ).bind(address).first("raw");
    assert.equal(typeof raw, "string");
    assert.equal(String(raw).includes(MAIL_MARKER), true);
}

async function telegramInitData(userId) {
    const params = new URLSearchParams();
    params.set("auth_date", String(Math.floor(Date.now() / 1000)));
    params.set("user", JSON.stringify({ id: userId }));
    params.sort();
    const dataToCheck = [...params.entries()].map(([key, value]) => `${key}=${value}`).join("\n");
    const encoder = new TextEncoder();
    const cryptoKey = await crypto.subtle.importKey(
        "raw",
        encoder.encode("WebAppData"),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
    );
    const secretKeyBuffer = await crypto.subtle.sign(
        "HMAC",
        cryptoKey,
        encoder.encode(PLACEHOLDER_BOT_TOKEN)
    );
    const secretKey = await crypto.subtle.importKey(
        "raw",
        secretKeyBuffer,
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
    );
    const mac = await crypto.subtle.sign("HMAC", secretKey, encoder.encode(dataToCheck));
    const hash = [...new Uint8Array(mac)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
    params.set("hash", hash);
    return params.toString();
}

describe("mailbox token revocation after password change", { concurrency: false }, () => {
    before(async () => {
        bundleDir = await mkdtemp(path.join(tmpdir(), "mailbox-token-revocation-"));
        const outfile = path.join(bundleDir, "worker.cjs");
        await esbuild.build({
            absWorkingDir: workerDir,
            entryPoints: ["src/worker.ts"],
            outfile,
            bundle: true,
            format: "cjs",
            platform: "node",
            conditions: ["workerd", "worker", "browser"],
            logLevel: "silent",
            plugins: [{
                name: "cloudflare-builtin-stub",
                setup(build) {
                    build.onResolve({ filter: /^cloudflare:/ }, (args) => ({
                        path: args.path,
                        namespace: "cloudflare-builtin-stub",
                    }));
                    // worker-mailer and the verified-address sender import these
                    // only when a message is actually handed to SMTP or Email Routing.
                    // Password-revocation checks return before that. The stub throws
                    // if a test reaches it, so a send cannot succeed through it.
                    build.onLoad({ filter: /.*/, namespace: "cloudflare-builtin-stub" }, () => ({
                        contents: `
                            export function connect() {
                                throw new Error("cloudflare sockets are not available in this test");
                            }
                            export class EmailMessage {
                                constructor() {
                                    throw new Error("cloudflare email is not available in this test");
                                }
                            }
                        `,
                        loader: "js",
                    }));
                },
            }],
        });
        proxy = await getPlatformProxy({
            configPath,
            envFiles: [],
            persist: false,
        });
        worker = createRequire(outfile)(outfile).default;
        const initialized = await api("/admin/db_initialize", { method: "POST", admin: true });
        assert.equal(initialized.status, 200, `db init failed: ${initialized.status} ${initialized.text.slice(0, 180)}`);
        const users = await api("/admin/user_settings", {
            method: "POST",
            admin: true,
            json: {
                enable: true,
                enableMailVerify: false,
                maxAddressCount: 5,
            },
        });
        assert.equal(users.status, 200, `user settings failed: ${users.status} ${users.text.slice(0, 180)}`);
    });

    beforeEach(() => {
        failures = [];
    });

    after(async () => {
        if (proxy) {
            await proxy.dispose();
        }
        if (bundleDir) {
            await rm(bundleDir, { recursive: true, force: true });
        }
    });

    it("rejects the address-creation token for inbox reads after the password changes", async () => {
        const box = await createMailbox();
        await assertTokenReadsMail(box.jwt, "creation token before password change");
        await changePassword(box.jwt, PLACEHOLDER_PASSWORD);

        await assertRevoked(box.jwt, "GET /api/mails", { method: "GET", path: "/api/mails?limit=10&offset=0" });
        await assertRevoked(box.jwt, "GET /api/mail/:id", { method: "GET", path: `/api/mail/${box.mailId}` });
        await assertRevoked(box.jwt, "GET /api/settings", { method: "GET", path: "/api/settings" });
        await mailStillPresent(box.address);

        const fresh = await login(box.address, PLACEHOLDER_PASSWORD);
        assert.equal(fresh.status, 200, `login with the new password failed: ${fresh.status}`);
        await assertTokenReadsMail(JSON.parse(fresh.text).jwt, "token issued by login after the password change");
        finish();
    });

    it("rejects a password-login token after a later password change", async () => {
        const box = await createMailbox();
        await changePassword(box.jwt, PLACEHOLDER_PASSWORD);
        const first = await login(box.address, PLACEHOLDER_PASSWORD);
        assert.equal(first.status, 200);
        const session = JSON.parse(first.text).jwt;
        await assertTokenReadsMail(session, "login token before the next password change");

        await changePassword(session, PLACEHOLDER_NEXT_PASSWORD);
        await assertRevoked(session, "login token after the next password change", {
            method: "GET",
            path: "/api/mails?limit=10&offset=0",
        });
        await assertRevoked(box.jwt, "creation token after the next password change", {
            method: "GET",
            path: `/api/mail/${box.mailId}`,
        });

        const oldPassword = await login(box.address, PLACEHOLDER_PASSWORD);
        assert.equal(oldPassword.status, 401);
        const fresh = await login(box.address, PLACEHOLDER_NEXT_PASSWORD);
        assert.equal(fresh.status, 200);
        await assertTokenReadsMail(JSON.parse(fresh.text).jwt, "token issued after the later password change");
        await mailStillPresent(box.address);
        finish();
    });

    it("does not let a revoked token delete or clear mail", async () => {
        const box = await createMailbox();
        await proxy.env.DB.prepare(
            `INSERT INTO sendbox (address, raw) VALUES (?, ?)`
        ).bind(box.address, JSON.stringify({ subject: MAIL_MARKER })).run();
        await changePassword(box.jwt, PLACEHOLDER_PASSWORD);

        const deleted = await api(`/api/mails/${box.mailId}`, { method: "DELETE", token: box.jwt });
        const rawAfterDelete = await proxy.env.DB.prepare(
            `SELECT raw FROM raw_mails WHERE address = ? AND id = ?`
        ).bind(box.address, box.mailId).first("raw");
        if (deleted.status !== 401 || rawAfterDelete == null) {
            failures.push(`${rejectMessage("DELETE /api/mails/:id", deleted.status, deleted.text)}; row still stored: ${rawAfterDelete != null}`);
        }
        await assertRevoked(box.jwt, "DELETE /api/clear_inbox", {
            method: "DELETE",
            path: "/api/clear_inbox",
        });
        await assertRevoked(box.jwt, "DELETE /api/clear_sent_items", {
            method: "DELETE",
            path: "/api/clear_sent_items",
        });
        const sendId = await proxy.env.DB.prepare(
            `SELECT id FROM sendbox WHERE address = ?`
        ).bind(box.address).first("id");
        await assertRevoked(box.jwt, "DELETE /api/sendbox/:id", {
            method: "DELETE",
            path: `/api/sendbox/${sendId}`,
        });
        await assertRevoked(box.jwt, "GET /api/sendbox", {
            method: "GET",
            path: "/api/sendbox?limit=10&offset=0",
        });
        await assertRevoked(box.jwt, "DELETE /api/delete_address", {
            method: "DELETE",
            path: "/api/delete_address",
        });

        const rawLeft = await proxy.env.DB.prepare(
            `SELECT raw FROM raw_mails WHERE address = ?`
        ).bind(box.address).first("raw");
        if (rawLeft == null || !String(rawLeft).includes(MAIL_MARKER)) {
            failures.push("inbox message was removed by a token issued before the password change");
        }
        const sent = await proxy.env.DB.prepare(
            `SELECT raw FROM sendbox WHERE address = ?`
        ).bind(box.address).first("raw");
        if (sent == null || !String(sent).includes(MAIL_MARKER)) {
            failures.push("sent item was removed by a token issued before the password change");
        }
        const addressId = await proxy.env.DB.prepare(
            `SELECT id FROM address WHERE name = ?`
        ).bind(box.address).first("id");
        if (addressId !== box.addressId) {
            failures.push("address row was removed by a token issued before the password change");
        }

        const fresh = await login(box.address, PLACEHOLDER_PASSWORD);
        if (fresh.status !== 200) {
            failures.push(`owner login after the password change failed: ${fresh.status}`);
        } else {
            await assertTokenReadsMail(JSON.parse(fresh.text).jwt, "owner login after revoked deletes");
        }
        finish();
    });

    it("does not let a revoked token send mail or open send access", async () => {
        const box = await createMailbox();
        await proxy.env.DB.prepare(
            `INSERT INTO address_sender (address, balance, enabled) VALUES (?, 1, 1)`
        ).bind(box.address).run();
        await changePassword(box.jwt, PLACEHOLDER_PASSWORD);

        const message = {
            from_name: "owner",
            to_mail: "dest@example.test",
            to_name: "dest",
            subject: "subject",
            content: MAIL_MARKER,
            is_html: false,
        };
        const sendAttempts = [
            ["POST /api/send_mail", { method: "POST", path: "/api/send_mail", json: message }],
            ["POST /external/api/send_mail", {
                method: "POST",
                path: "/external/api/send_mail",
                json: { token: box.jwt, ...message },
            }],
            ["POST /api/requset_send_mail_access", { method: "POST", path: "/api/requset_send_mail_access" }],
        ];
        const sendFailures = [];
        for (const [operation, request] of sendAttempts) {
            const response = await api(request.path, {
                method: request.method,
                token: box.jwt,
                json: request.json,
            });
            if (response.status !== 401 || response.text.includes(MAIL_MARKER)) {
                sendFailures.push(`${operation} status ${response.status}: ${response.text.slice(0, 160)}`);
            }
        }
        assert.deepEqual(sendFailures, []);

        const balance = await proxy.env.DB.prepare(
            `SELECT balance FROM address_sender WHERE address = ?`
        ).bind(box.address).first("balance");
        assert.equal(balance, 1);
        const sentCount = await proxy.env.DB.prepare(
            `SELECT count(*) as count FROM sendbox WHERE address = ?`
        ).bind(box.address).first("count");
        assert.equal(sentCount, 0);
        const accessRows = await proxy.env.DB.prepare(
            `SELECT count(*) as count FROM address_sender WHERE address = ?`
        ).bind(box.address).first("count");
        assert.equal(accessRows, 1);
    });

    it("does not let a revoked token change the password again or mailbox settings", async () => {
        const box = await createMailbox();
        await changePassword(box.jwt, PLACEHOLDER_PASSWORD);

        await assertRevoked(box.jwt, "POST /api/address_change_password", {
            method: "POST",
            path: "/api/address_change_password",
            json: { new_password: PLACEHOLDER_NEXT_PASSWORD },
        });
        const attackerLogin = await login(box.address, PLACEHOLDER_NEXT_PASSWORD);
        if (attackerLogin.status !== 401) {
            failures.push(`password set by the old token was accepted (status ${attackerLogin.status})`);
        }
        const ownerLogin = await login(box.address, PLACEHOLDER_PASSWORD);
        if (ownerLogin.status !== 200) {
            failures.push(`owner password no longer logs in (status ${ownerLogin.status})`);
        }

        await assertRevoked(box.jwt, "POST /api/auto_reply", {
            method: "POST",
            path: "/api/auto_reply",
            json: {
                auto_reply: {
                    name: "n",
                    subject: "s",
                    source_prefix: "",
                    message: MAIL_MARKER,
                    enabled: true,
                },
            },
        });
        await assertRevoked(box.jwt, "GET /api/auto_reply", { method: "GET", path: "/api/auto_reply" });
        const reply = await proxy.env.DB.prepare(
            `SELECT message FROM auto_reply_mails WHERE address = ?`
        ).bind(box.address).first("message");
        if (reply != null) {
            failures.push("auto reply was saved by a token issued before the password change");
        }

        await assertRevoked(box.jwt, "POST /api/webhook/settings", {
            method: "POST",
            path: "/api/webhook/settings",
            json: {
                enabled: true,
                url: "http://127.0.0.1:9/hook",
                method: "POST",
                headers: "{}",
                body: "{}",
            },
        });
        await assertRevoked(box.jwt, "GET /api/webhook/settings", {
            method: "GET",
            path: "/api/webhook/settings",
        });
        const stored = await proxy.env.KV.get(`temp-mail-webhook-user-settings:${box.address}`);
        if (stored != null) {
            failures.push("webhook settings were saved by a token issued before the password change");
        }
        finish();
    });

    it("does not let a revoked token use attachment routes", async () => {
        const box = await createMailbox();
        await changePassword(box.jwt, PLACEHOLDER_PASSWORD);
        const key = { key: "note.txt" };
        await assertRevoked(box.jwt, "GET /api/attachment/list", { method: "GET", path: "/api/attachment/list" });
        await assertRevoked(box.jwt, "POST /api/attachment/get_url", {
            method: "POST",
            path: "/api/attachment/get_url",
            json: key,
        });
        await assertRevoked(box.jwt, "POST /api/attachment/put_url", {
            method: "POST",
            path: "/api/attachment/put_url",
            json: key,
        });
        await assertRevoked(box.jwt, "POST /api/attachment/delete", {
            method: "POST",
            path: "/api/attachment/delete",
            json: key,
        });
        finish();
    });

    it("rejects tokens issued before an admin password reset", async () => {
        const box = await createMailbox();
        await changePassword(box.jwt, PLACEHOLDER_PASSWORD);
        const session = await login(box.address, PLACEHOLDER_PASSWORD);
        assert.equal(session.status, 200);
        const oldToken = JSON.parse(session.text).jwt;
        await assertTokenReadsMail(oldToken, "login token before admin reset");

        const reset = await api(`/admin/address/${box.addressId}/reset_password`, {
            method: "POST",
            admin: true,
            json: { password: PLACEHOLDER_ADMIN_PASSWORD },
        });
        assert.equal(reset.status, 200, `admin reset failed: ${reset.status} ${reset.text.slice(0, 180)}`);

        await assertRevoked(oldToken, "login token after admin reset", {
            method: "GET",
            path: "/api/mails?limit=10&offset=0",
        });
        await assertRevoked(box.jwt, "creation token after admin reset", {
            method: "GET",
            path: `/api/mail/${box.mailId}`,
        });
        await mailStillPresent(box.address);

        const shown = await api(`/admin/show_password/${box.addressId}`, { admin: true });
        assert.equal(shown.status, 200, `admin show password failed: ${shown.status}`);
        await assertTokenReadsMail(JSON.parse(shown.text).jwt, "token issued by admin after the reset");
        finish();
    });

    it("rejects a mailbox token minted for a bound user before the password change", async () => {
        const box = await createMailbox();
        const email = `user${seq}@example.test`;
        const registered = await api("/user_api/register", {
            method: "POST",
            json: { email, password: PLACEHOLDER_USER_PASSWORD },
        });
        assert.equal(registered.status, 200, `register failed: ${registered.status} ${registered.text.slice(0, 180)}`);
        const userLogin = await api("/user_api/login", {
            method: "POST",
            json: { email, password: PLACEHOLDER_USER_PASSWORD },
        });
        assert.equal(userLogin.status, 200, `user login failed: ${userLogin.status} ${userLogin.text.slice(0, 180)}`);
        const userToken = JSON.parse(userLogin.text).jwt;
        const bound = await api("/user_api/bind_address", {
            method: "POST",
            token: box.jwt,
            userToken,
            json: {},
        });
        assert.equal(bound.status, 200, `bind failed: ${bound.status} ${bound.text.slice(0, 180)}`);
        const minted = await api(`/user_api/bind_address_jwt/${box.addressId}`, { userToken });
        assert.equal(minted.status, 200, `bind jwt failed: ${minted.status} ${minted.text.slice(0, 180)}`);
        const boundToken = JSON.parse(minted.text).jwt;
        await assertTokenReadsMail(boundToken, "bound-user token before password change");

        await changePassword(box.jwt, PLACEHOLDER_PASSWORD);
        await assertRevoked(boundToken, "bound-user token after password change", {
            method: "GET",
            path: "/api/mails?limit=10&offset=0",
        });

        const reminted = await api(`/user_api/bind_address_jwt/${box.addressId}`, { userToken });
        assert.equal(reminted.status, 200);
        await assertTokenReadsMail(JSON.parse(reminted.text).jwt, "bound-user token issued after password change");
        finish();
    });

    it("rejects a telegram-stored mailbox token after the password change", async () => {
        const box = await createMailbox();
        const initData = await telegramInitData(900000 + seq);
        const bound = await api("/telegram/bind_address", {
            method: "POST",
            json: { initData, jwt: box.jwt },
        });
        assert.equal(bound.status, 200, `telegram bind failed: ${bound.status} ${bound.text.slice(0, 180)}`);
        const before = await api("/telegram/get_mail", {
            method: "POST",
            json: { initData, mailId: box.mailId },
        });
        assert.equal(before.status, 200, `telegram get_mail before change failed: ${before.status} ${before.text.slice(0, 180)}`);
        assert.equal(before.text.includes(MAIL_MARKER), true);

        await changePassword(box.jwt, PLACEHOLDER_PASSWORD);
        const after = await api("/telegram/get_mail", {
            method: "POST",
            json: { initData, mailId: box.mailId },
        });
        if (after.status === 200 || after.text.includes(MAIL_MARKER) || (after.status !== 401 && after.status !== 403)) {
            failures.push(rejectMessage("POST /telegram/get_mail", after.status, after.text));
        }
        await mailStillPresent(box.address);
        finish();
    });

    it("does not let one mailbox token read another mailbox", async () => {
        const first = await createMailbox();
        const second = await createMailbox();
        const listed = await listMails(first.jwt);
        assert.equal(listed.status, 200);
        const parsed = JSON.parse(listed.text);
        assert.equal(parsed.results.every((row) => row.address === first.address), true);
        const other = await api(`/api/mail/${second.mailId}`, { token: first.jwt });
        assert.equal(other.text.includes(MAIL_MARKER) && other.text.includes(second.address), false);
    });
});
