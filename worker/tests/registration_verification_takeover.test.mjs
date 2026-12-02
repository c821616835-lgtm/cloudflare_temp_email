import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { Jwt } from "hono/utils/jwt";
import PostalMime from "postal-mime";

import worker from "../src/worker.ts";
import { createD1Database, createEnv, createKv, seedRegistrationSettings } from "./support/bindings.mjs";

const ORIGINAL_PASSWORD = "placeholder-original-password";
const ATTACKER_PASSWORD = "placeholder-attacker-password";

/**
 * These tests describe the registration verification behavior that must hold
 * once the account-takeover bug is fixed. They are expected to fail while
 * the current code is in place.
 *
 * Limits encoded here:
 * - Five wrong codes delete the stored verification secret.
 * - The 20th verification or registration request for one email is rejected
 *   with 429 even when each request comes from a different IP and the
 *   RATE_LIMITER binding is absent.
 */

let ipSequence = 0;

function nextIp() {
    ipSequence += 1;
    const host = ipSequence % 200;
    return `203.0.113.${host + 1}`;
}

function wrongCode(realCode, index) {
    const base = Number(realCode);
    const candidate = 100000 + ((base + 1 + index) % 900000);
    return String(candidate);
}

async function post(env, pathname, body, ip = nextIp()) {
    const response = await worker.fetch(new Request(`http://worker.test${pathname}`, {
        method: "POST",
        headers: {
            "content-type": "application/json",
            "cf-connecting-ip": ip,
        },
        body: JSON.stringify(body),
    }), env, {
        waitUntil() {},
        passThroughOnException() {},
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

async function codeFromMail(message) {
    assert.ok(message, "verification email was not handed to the send binding");
    const parsed = await PostalMime.parse(message.raw);
    const text = parsed.text || "";
    const match = text.match(/Your verify code is (\d{6})/);
    assert.ok(match, "verification email did not contain the six-digit code");
    return match[1];
}

function setup(recipients) {
    const database = createD1Database();
    const kv = createKv();
    seedRegistrationSettings(database.sqlite, recipients);
    const env = createEnv(database, kv);
    return { database, env };
}

async function requestCode(env, email) {
    const before = env.sentMessages.length;
    const response = await post(env, "/user_api/verify_code", { email });
    assert.equal(response.status, 200, response.text);
    const message = env.sentMessages[before];
    return codeFromMail(message);
}

describe("registration verification account takeover", { concurrency: 1 }, () => {
    test("verification code is not produced by Math.random and is not stored as the raw code", async () => {
        const email = "code-storage@example.com";
        const { env } = setup([email]);
        const samples = [];
        const original = Math.random;
        Math.random = () => {
            const value = original();
            samples.push(value);
            return value;
        };
        let code;
        try {
            code = await requestCode(env, email);
        } finally {
            Math.random = original;
        }
        const derived = samples.map((value) => Math.floor(100000 + value * 900000).toString());
        const stored = await env.KV.get(`temp-mail:${email}`);
        const storedIsHash = typeof stored === "string"
            && stored.trim() !== code
            && !/^\d{6}$/.test(stored.trim());
        assert.equal(
            derived.includes(code),
            false,
            "verification code must come from a cryptographic random source"
        );
        assert.equal(storedIsHash, true, "verification secret must be stored only as a hash");
    });

    test("five wrong registration codes delete the secret and the correct code no longer registers", async () => {
        const email = "attempt-limit@example.com";
        const { database, env } = setup([email]);
        const code = await requestCode(env, email);
        for (let index = 0; index < 5; index += 1) {
            const response = await post(env, "/user_api/register", {
                email,
                password: ATTACKER_PASSWORD,
                code: wrongCode(code, index),
            });
            assert.equal(response.status, 400, response.text);
        }
        const correct = await post(env, "/user_api/register", {
            email,
            password: ATTACKER_PASSWORD,
            code,
        });
        const stored = await env.KV.get(`temp-mail:${email}`);
        const created = database.sqlite.prepare(
            `SELECT id FROM users WHERE user_email = ?`
        ).get(email);
        assert.equal(correct.status, 400, `correct code was accepted with status ${correct.status}`);
        assert.equal(stored == null, true, "verification secret must be deleted after five wrong codes");
        assert.equal(created, undefined);
    });

    test("a code that has already registered a user cannot replace that password", async () => {
        const email = "single-use@example.com";
        const { env } = setup([email]);
        const code = await requestCode(env, email);
        const created = await post(env, "/user_api/register", {
            email,
            password: ORIGINAL_PASSWORD,
            code,
        });
        assert.equal(created.status, 200, created.text);
        await post(env, "/user_api/register", {
            email,
            password: ATTACKER_PASSWORD,
            code,
        });
        const originalLogin = await post(env, "/user_api/login", {
            email,
            password: ORIGINAL_PASSWORD,
        });
        const attackerLogin = await post(env, "/user_api/login", {
            email,
            password: ATTACKER_PASSWORD,
        });
        await assertLoginRejected(env, attackerLogin, email);
        assert.equal(originalLogin.status, 200, "original password must still log in");
    });

    test("registering an existing account with its verification code does not replace the password", async () => {
        const email = "existing-user@example.com";
        const { database, env } = setup([email]);
        database.sqlite.prepare(
            `INSERT INTO users (user_email, password, user_info) VALUES (?, ?, ?)`
        ).run(email, ORIGINAL_PASSWORD, "{}");
        const code = await requestCode(env, email);
        await post(env, "/user_api/register", {
            email,
            password: ATTACKER_PASSWORD,
            code,
        });
        const originalLogin = await post(env, "/user_api/login", {
            email,
            password: ORIGINAL_PASSWORD,
        });
        const attackerLogin = await post(env, "/user_api/login", {
            email,
            password: ATTACKER_PASSWORD,
        });
        const storedPassword = database.sqlite.prepare(
            `SELECT password FROM users WHERE user_email = ?`
        ).get(email).password;
        await assertLoginRejected(env, attackerLogin, email);
        assert.equal(storedPassword === ORIGINAL_PASSWORD, true, "registration replaced the stored password");
        assert.equal(originalLogin.status, 200, "original password must still log in");
    });

    test("registration is rate limited per email when the rate limiter binding is absent", async () => {
        const email = "register-limit@example.com";
        const { env } = setup([email]);
        await requestCode(env, email);
        const statuses = [];
        for (let index = 0; index < 20; index += 1) {
            const response = await post(env, "/user_api/register", {
                email,
                password: ATTACKER_PASSWORD,
                code: wrongCode("100000", index),
            });
            statuses.push(response.status);
        }
        assert.equal(
            statuses[19],
            429,
            `expected the 20th registration for one email to be rate limited, got ${statuses.join(",")}`
        );
    });

    test("verification requests are rate limited per email when the rate limiter binding is absent", async () => {
        const email = "verify-limit@example.com";
        const { env } = setup([email]);
        const statuses = [];
        for (let index = 0; index < 20; index += 1) {
            const response = await post(env, "/user_api/verify_code", { email });
            statuses.push(response.status);
            await env.KV.delete(`temp-mail:${email}`);
        }
        assert.equal(
            statuses[19],
            429,
            `expected the 20th verification request for one email to be rate limited, got ${statuses.join(",")}`
        );
    });

    test("register does not require turnstile and still must not replace an existing password", async () => {
        const email = "turnstile-register@example.com";
        const database = createD1Database();
        const kv = createKv();
        seedRegistrationSettings(database.sqlite, [email]);
        const env = createEnv(database, kv, { turnstile: true });
        database.sqlite.prepare(
            `INSERT INTO users (user_email, password, user_info) VALUES (?, ?, ?)`
        ).run(email, ORIGINAL_PASSWORD, "{}");
        const originalFetch = globalThis.fetch;
        globalThis.fetch = async (input, init) => {
            const url = typeof input === "string" ? input : input.url;
            if (url === "https://challenges.cloudflare.com/turnstile/v0/siteverify") {
                assert.equal(init?.method, "POST");
                return new Response(JSON.stringify({ success: true }), {
                    status: 200,
                    headers: { "content-type": "application/json" },
                });
            }
            return originalFetch(input, init);
        };
        try {
            const issued = await post(env, "/user_api/verify_code", {
                email,
                cf_token: "placeholder-turnstile-token",
            });
            assert.equal(issued.status, 200, issued.text);
            const code = await codeFromMail(env.sentMessages.at(-1));
            const withoutToken = await post(env, "/user_api/verify_code", { email: "other@example.com" });
            assert.notEqual(withoutToken.status, 200);
            await post(env, "/user_api/register", {
                email,
                password: ATTACKER_PASSWORD,
                code,
            });
        } finally {
            globalThis.fetch = originalFetch;
        }
        const originalLogin = await post(env, "/user_api/login", {
            email,
            password: ORIGINAL_PASSWORD,
        });
        const attackerLogin = await post(env, "/user_api/login", {
            email,
            password: ATTACKER_PASSWORD,
        });
        await assertLoginRejected(env, attackerLogin, email);
        assert.equal(originalLogin.status, 200, "original password must still log in");
    });
});

async function assertLoginRejected(env, login, email) {
    if (login.status !== 200) {
        return;
    }
    const payload = await Jwt.verify(login.json.jwt, env.JWT_SECRET, "HS256");
    assert.equal(payload.user_email, email);
    assert.fail("login with the replacement password returned a valid user token");
}
