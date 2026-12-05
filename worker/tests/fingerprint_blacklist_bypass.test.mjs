/**
 * Spec for the fingerprint blocklist.
 *
 * When the IP blacklist is enabled and fingerprintBlacklist is non-empty,
 * a caller must be rejected before any mailbox, account, verification code,
 * outbound mail request, or sendbox row is created if the x-fingerprint
 * header is missing, empty, or only whitespace, or if it matches a saved
 * pattern. A different fingerprint is not rejected by this check. IP and ASN
 * patterns on the same filter still reject when they match.
 *
 * These tests fail while a missing or blank fingerprint skips the check.
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { after, before, beforeEach, describe, it } from "node:test";
import path from "node:path";
import { fileURLToPath } from "node:url";

const requireFromWrangler = createRequire(realpathSync(new URL("../node_modules/wrangler/package.json", import.meta.url)));
const { Miniflare } = requireFromWrangler("miniflare");

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DOMAIN = "example.test";
const CLEAN_IP = "203.0.113.10";
const CLEAN_ASN = "Example Networks";
const BANNED_FINGERPRINT = "bannedfingerprint0123456789abcdef";
const OTHER_FINGERPRINT = "allowedfingerprint0123456789abcdef";
const BANNED_FINGERPRINT_REGEX = "^bannedfingerprint0123456789abcdef$";
const ADMIN_AUTH = "test-admin-auth-placeholder";
const VERIFY_ADDRESS = `verify@${DOMAIN}`;
const MAIL = {
    from_name: "Tester",
    to_name: "Person",
    to_mail: "person@example.test",
    subject: "Hello",
    content: "Body",
    is_html: false,
};

let worker;
let caseNumber = 0;
const outbound = [];

function fingerprintSettings({
    enabled = true,
    blacklist = [],
    asnBlacklist = [],
    fingerprintBlacklist = [BANNED_FINGERPRINT],
} = {}) {
    return { enabled, blacklist, asnBlacklist, fingerprintBlacklist };
}

async function call(pathname, {
    method = "GET",
    fingerprint = "omit",
    body,
    ip = CLEAN_IP,
    asn = CLEAN_ASN,
    authorization,
    admin = false,
} = {}) {
    const headers = {};
    if (body !== undefined) {
        headers["content-type"] = "application/json";
    }
    if (ip !== undefined && ip !== null) {
        headers["cf-connecting-ip"] = ip;
    }
    if (fingerprint !== "omit") {
        headers["x-fingerprint"] = fingerprint;
    }
    if (authorization) {
        headers.authorization = `Bearer ${authorization}`;
    }
    if (admin) {
        headers["x-admin-auth"] = ADMIN_AUTH;
    }
    const response = await worker.dispatchFetch(`http://example.test${pathname}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        cf: asn ? { asOrganization: asn } : undefined,
    });
    const text = await response.text();
    return { status: response.status, text };
}

function jsonBody(result, expectedStatus = 200) {
    if (result.status !== expectedStatus) {
        assert.fail(`HTTP ${result.status}: ${result.text}`);
    }
    return JSON.parse(result.text);
}

async function admin(pathname, options = {}) {
    return jsonBody(await call(pathname, { ...options, admin: true, fingerprint: "omit" }));
}

async function counts() {
    const stats = await admin("/admin/statistics");
    return {
        addresses: Number(stats.addressCount),
        users: Number(stats.userCount),
        sendbox: Number(stats.sendMailCount),
    };
}

async function senderBalance(address) {
    const listed = await admin(
        `/admin/address_sender?address=${encodeURIComponent(address)}&limit=10&offset=0`
    );
    const row = (listed.results ?? []).find((item) => item.address === address);
    return row ? Number(row.balance) : null;
}

async function setSenderBalance(address, balance) {
    const listed = await admin(
        `/admin/address_sender?address=${encodeURIComponent(address)}&limit=10&offset=0`
    );
    const row = (listed.results ?? []).find((item) => item.address === address);
    assert.ok(row, `no send balance for ${address}`);
    await admin("/admin/address_sender", {
        method: "POST",
        body: { address, address_id: row.id, balance, enabled: true },
    });
}

function assertFingerprintDenied(result) {
    assert.equal(result.status, 403);
    assert.match(result.text, /fingerprint/i);
}

async function assertUnchanged(before, balances) {
    assert.equal(outbound.length, 0);
    const after = await counts();
    assert.deepEqual(after, before);
    for (const [address, balance] of Object.entries(balances)) {
        assert.equal(await senderBalance(address), balance);
    }
}

async function createMailbox(name) {
    const created = jsonBody(await call("/api/new_address", {
        method: "POST",
        fingerprint: OTHER_FINGERPRINT,
        body: { name, domain: DOMAIN },
    }));
    assert.equal(typeof created.address, "string");
    assert.equal(typeof created.jwt, "string");
    assert.equal(outbound.length, 0);
    outbound.length = 0;
    const access = await call("/api/requset_send_mail_access", {
        method: "POST",
        fingerprint: OTHER_FINGERPRINT,
        authorization: created.jwt,
        body: {},
    });
    assert.equal(access.status, 200);
    assert.equal(outbound.length, 0);
    outbound.length = 0;
    return created;
}

describe("fingerprint blocklist bypass", { timeout: 180000 }, () => {
    before(async () => {
        process.env.WRANGLER_SEND_METRICS = "false";
        process.env.WRANGLER_LOG = "error";
        process.env.CI = "true";
        const workerdPkg = path.dirname(requireFromWrangler.resolve("workerd/package.json"));
        const workerdBin = path.join(workerdPkg, "bin", process.platform === "win32" ? "workerd.exe" : "workerd");
        if (!existsSync(workerdBin)) {
            execFileSync(process.execPath, [path.join(workerdPkg, "install.js")], { stdio: "inherit" });
        }
        const outdir = mkdtempSync(path.join(tmpdir(), "fingerprint-worker-"));
        execFileSync("pnpm", [
            "exec", "wrangler", "deploy", "--dry-run",
            "--outdir", outdir,
            "--config", path.join(HERE, "local-worker.toml"),
            "--minify", "false",
        ], { cwd: path.join(HERE, ".."), stdio: "inherit" });
        worker = new Miniflare({
            name: "cloudflare_temp_email_fingerprint_test",
            modulesRoot: outdir,
            scriptPath: path.join(outdir, "worker.js"),
            modules: true,
            compatibilityDate: "2025-04-01",
            compatibilityFlags: ["nodejs_compat"],
            d1Databases: { DB: "fingerprint-test" },
            kvNamespaces: { KV: "fingerprint-kv" },
            bindings: {
                JWT_SECRET: "test-jwt-secret-placeholder",
                ENABLE_USER_CREATE_EMAIL: true,
                PREFIX: "",
                DOMAINS: ["example.test"],
                DEFAULT_DOMAINS: ["example.test"],
                DEFAULT_SEND_BALANCE: 2,
                ADMIN_PASSWORDS: ["test-admin-auth-placeholder"],
                RESEND_TOKEN: "test-resend-token-placeholder",
            },
            outboundService: async (request) => {
                const url = new URL(request.url);
                await request.arrayBuffer();
                outbound.push({ method: request.method, href: url.href });
                if (url.origin === "https://api.resend.com" && url.pathname === "/emails" && request.method === "POST") {
                    return new Response(JSON.stringify({ id: "local-test-email" }), {
                        status: 200,
                        headers: { "content-type": "application/json" },
                    });
                }
                return new Response("unexpected outbound request", { status: 599 });
            },
        });
        const initialized = await call("/admin/db_initialize", {
            method: "POST",
            admin: true,
            body: {},
        });
        assert.equal(initialized.status, 200, initialized.text);
    });

    after(async () => {
        await worker?.dispose();
    });

    beforeEach(() => {
        caseNumber += 1;
        outbound.length = 0;
    });

    describe("POST /api/new_address", () => {
        beforeEach(async () => {
            await admin("/admin/ip_blacklist/settings", {
                method: "POST",
                body: fingerprintSettings(),
            });
        });

        for (const [label, fingerprint] of [
            ["an omitted x-fingerprint header", "omit"],
            ["an empty x-fingerprint header", ""],
            ["a whitespace-only x-fingerprint header", "   "],
        ]) {
            it(`rejects ${label} and does not create a mailbox`, async () => {
                const before = await counts();
                const result = await call("/api/new_address", {
                    method: "POST",
                    fingerprint,
                    body: { name: `box${caseNumber}`, domain: DOMAIN },
                });
                assertFingerprintDenied(result);
                await assertUnchanged(before, {});
            });
        }

        it("rejects a fingerprint that matches a saved plain pattern", async () => {
            const before = await counts();
            const result = await call("/api/new_address", {
                method: "POST",
                fingerprint: BANNED_FINGERPRINT,
                body: { name: `box${caseNumber}`, domain: DOMAIN },
            });
            assertFingerprintDenied(result);
            await assertUnchanged(before, {});
        });

        it("rejects a missing header when the saved pattern is a regular expression", async () => {
            await admin("/admin/ip_blacklist/settings", {
                method: "POST",
                body: fingerprintSettings({
                    fingerprintBlacklist: [BANNED_FINGERPRINT_REGEX],
                }),
            });
            const before = await counts();
            const result = await call("/api/new_address", {
                method: "POST",
                fingerprint: "omit",
                body: { name: `box${caseNumber}`, domain: DOMAIN },
            });
            assertFingerprintDenied(result);
            await assertUnchanged(before, {});
        });

        it("rejects a fingerprint that matches a saved regular expression", async () => {
            await admin("/admin/ip_blacklist/settings", {
                method: "POST",
                body: fingerprintSettings({
                    fingerprintBlacklist: [BANNED_FINGERPRINT_REGEX],
                }),
            });
            const before = await counts();
            const result = await call("/api/new_address", {
                method: "POST",
                fingerprint: BANNED_FINGERPRINT,
                body: { name: `box${caseNumber}`, domain: DOMAIN },
            });
            assertFingerprintDenied(result);
            await assertUnchanged(before, {});
        });

        it("creates a mailbox for a fingerprint that is not listed", async () => {
            const before = await counts();
            const result = await call("/api/new_address", {
                method: "POST",
                fingerprint: OTHER_FINGERPRINT,
                body: { name: `box${caseNumber}`, domain: DOMAIN },
            });
            assert.equal(result.status, 200);
            const after = await counts();
            assert.equal(after.addresses, before.addresses + 1);
            assert.equal(outbound.length, 0);
        });

        it("creates a mailbox when the fingerprint list is empty and the header is omitted", async () => {
            await admin("/admin/ip_blacklist/settings", {
                method: "POST",
                body: fingerprintSettings({ fingerprintBlacklist: [] }),
            });
            const before = await counts();
            const result = await call("/api/new_address", {
                method: "POST",
                fingerprint: "omit",
                body: { name: `box${caseNumber}`, domain: DOMAIN },
            });
            assert.equal(result.status, 200);
            const after = await counts();
            assert.equal(after.addresses, before.addresses + 1);
            assert.equal(outbound.length, 0);
        });

        it("creates a mailbox when the blacklist is disabled even if the fingerprint matches", async () => {
            await admin("/admin/ip_blacklist/settings", {
                method: "POST",
                body: fingerprintSettings({ enabled: false }),
            });
            const before = await counts();
            const result = await call("/api/new_address", {
                method: "POST",
                fingerprint: BANNED_FINGERPRINT,
                body: { name: `box${caseNumber}`, domain: DOMAIN },
            });
            assert.equal(result.status, 200);
            const after = await counts();
            assert.equal(after.addresses, before.addresses + 1);
            assert.equal(outbound.length, 0);
        });

        it("still rejects a listed IP when the fingerprint header is omitted", async () => {
            await admin("/admin/ip_blacklist/settings", {
                method: "POST",
                body: fingerprintSettings({ blacklist: [CLEAN_IP] }),
            });
            const before = await counts();
            const result = await call("/api/new_address", {
                method: "POST",
                fingerprint: "omit",
                body: { name: `box${caseNumber}`, domain: DOMAIN },
            });
            assert.equal(result.status, 403);
            assert.match(result.text, /access denied/i);
            await assertUnchanged(before, {});
        });

        it("still rejects a listed ASN when the fingerprint does not match", async () => {
            await admin("/admin/ip_blacklist/settings", {
                method: "POST",
                body: fingerprintSettings({ asnBlacklist: ["Banned Networks"] }),
            });
            const before = await counts();
            const result = await call("/api/new_address", {
                method: "POST",
                fingerprint: OTHER_FINGERPRINT,
                asn: "Banned Networks LLC",
                body: { name: `box${caseNumber}`, domain: DOMAIN },
            });
            assert.equal(result.status, 403);
            assert.match(result.text, /ASN organization is blacklisted/);
            await assertUnchanged(before, {});
        });
    });

    describe("POST /user_api/register", () => {
        beforeEach(async () => {
            await admin("/admin/ip_blacklist/settings", {
                method: "POST",
                body: fingerprintSettings(),
            });
            await admin("/admin/user_settings", {
                method: "POST",
                body: { enable: true, enableMailVerify: false },
            });
        });

        for (const [label, fingerprint] of [
            ["an omitted x-fingerprint header", "omit"],
            ["an empty x-fingerprint header", ""],
            ["a whitespace-only x-fingerprint header", "   "],
        ]) {
            it(`rejects ${label} and does not create an account`, async () => {
                const before = await counts();
                const result = await call("/user_api/register", {
                    method: "POST",
                    fingerprint,
                    body: { email: `user${caseNumber}@${DOMAIN}`, password: "test-password" },
                });
                assertFingerprintDenied(result);
                await assertUnchanged(before, {});
            });
        }

        it("rejects a fingerprint that matches a saved pattern", async () => {
            const before = await counts();
            const result = await call("/user_api/register", {
                method: "POST",
                fingerprint: BANNED_FINGERPRINT,
                body: { email: `user${caseNumber}@${DOMAIN}`, password: "test-password" },
            });
            assertFingerprintDenied(result);
            await assertUnchanged(before, {});
        });

        it("creates an account for a fingerprint that is not listed", async () => {
            const before = await counts();
            const result = await call("/user_api/register", {
                method: "POST",
                fingerprint: OTHER_FINGERPRINT,
                body: { email: `user${caseNumber}@${DOMAIN}`, password: "test-password" },
            });
            assert.equal(result.status, 200);
            const after = await counts();
            assert.equal(after.users, before.users + 1);
            assert.equal(outbound.length, 0);
        });
    });

    describe("POST /user_api/verify_code", () => {
        before(async () => {
            await admin("/admin/ip_blacklist/settings", {
                method: "POST",
                body: fingerprintSettings({ enabled: false, fingerprintBlacklist: [] }),
            });
            const mailbox = jsonBody(await call("/api/new_address", {
                method: "POST",
                fingerprint: "omit",
                body: { name: "verify", domain: DOMAIN },
            }));
            assert.equal(mailbox.address, VERIFY_ADDRESS);
            const access = await call("/api/requset_send_mail_access", {
                method: "POST",
                fingerprint: "omit",
                authorization: mailbox.jwt,
                body: {},
            });
            assert.equal(access.status, 200, access.text);
        });

        beforeEach(async () => {
            await admin("/admin/ip_blacklist/settings", {
                method: "POST",
                body: fingerprintSettings(),
            });
            await admin("/admin/user_settings", {
                method: "POST",
                body: {
                    enable: true,
                    enableMailVerify: true,
                    verifyMailSender: VERIFY_ADDRESS,
                },
            });
            await setSenderBalance(VERIFY_ADDRESS, 2);
            outbound.length = 0;
        });

        for (const [label, fingerprint] of [
            ["an omitted x-fingerprint header", "omit"],
            ["an empty x-fingerprint header", ""],
            ["a whitespace-only x-fingerprint header", "   "],
        ]) {
            it(`rejects ${label} and does not store a code or send mail`, async () => {
                const email = `code${caseNumber}@${DOMAIN}`;
                const before = await counts();
                const result = await call("/user_api/verify_code", {
                    method: "POST",
                    fingerprint,
                    body: { email },
                });
                assertFingerprintDenied(result);
                await assertUnchanged(before, { [VERIFY_ADDRESS]: 2 });
                const retry = await call("/user_api/verify_code", {
                    method: "POST",
                    fingerprint: OTHER_FINGERPRINT,
                    body: { email },
                });
                assert.equal(retry.status, 200);
            });
        }

        it("rejects a fingerprint that matches a saved pattern", async () => {
            const email = `code${caseNumber}@${DOMAIN}`;
            const before = await counts();
            const result = await call("/user_api/verify_code", {
                method: "POST",
                fingerprint: BANNED_FINGERPRINT,
                body: { email },
            });
            assertFingerprintDenied(result);
            await assertUnchanged(before, { [VERIFY_ADDRESS]: 2 });
            const retry = await call("/user_api/verify_code", {
                method: "POST",
                fingerprint: OTHER_FINGERPRINT,
                body: { email },
            });
            assert.equal(retry.status, 200);
        });

        it("stores a code and sends mail for a fingerprint that is not listed", async () => {
            const email = `code${caseNumber}@${DOMAIN}`;
            const before = await counts();
            const result = await call("/user_api/verify_code", {
                method: "POST",
                fingerprint: OTHER_FINGERPRINT,
                body: { email },
            });
            assert.equal(result.status, 200);
            const after = await counts();
            assert.equal(after.sendbox, before.sendbox + 1);
            assert.equal(await senderBalance(VERIFY_ADDRESS), 1);
            assert.equal(outbound.length, 1);
            assert.equal(outbound[0].href, "https://api.resend.com/emails");
            outbound.length = 0;
            const duplicate = await call("/user_api/verify_code", {
                method: "POST",
                fingerprint: OTHER_FINGERPRINT,
                body: { email },
            });
            assert.equal(duplicate.status, 400);
            assert.equal(outbound.length, 0);
        });
    });

    describe("POST /api/send_mail", () => {
        let mailbox;

        beforeEach(async () => {
            await admin("/admin/ip_blacklist/settings", {
                method: "POST",
                body: fingerprintSettings(),
            });
            mailbox = await createMailbox(`sender${caseNumber}`);
        });

        for (const [label, fingerprint] of [
            ["an omitted x-fingerprint header", "omit"],
            ["an empty x-fingerprint header", ""],
            ["a whitespace-only x-fingerprint header", "   "],
        ]) {
            it(`rejects ${label} and does not send mail`, async () => {
                const before = await counts();
                const result = await call("/api/send_mail", {
                    method: "POST",
                    fingerprint,
                    authorization: mailbox.jwt,
                    body: { ...MAIL, to_mail: `dest${caseNumber}@${DOMAIN}` },
                });
                assertFingerprintDenied(result);
                await assertUnchanged(before, { [mailbox.address]: 2 });
            });
        }

        it("rejects a fingerprint that matches a saved pattern", async () => {
            const before = await counts();
            const result = await call("/api/send_mail", {
                method: "POST",
                fingerprint: BANNED_FINGERPRINT,
                authorization: mailbox.jwt,
                body: { ...MAIL, to_mail: `dest${caseNumber}@${DOMAIN}` },
            });
            assertFingerprintDenied(result);
            await assertUnchanged(before, { [mailbox.address]: 2 });
        });

        it("sends mail for a fingerprint that is not listed", async () => {
            const before = await counts();
            const result = await call("/api/send_mail", {
                method: "POST",
                fingerprint: OTHER_FINGERPRINT,
                authorization: mailbox.jwt,
                body: { ...MAIL, to_mail: `dest${caseNumber}@${DOMAIN}` },
            });
            assert.equal(result.status, 200);
            const after = await counts();
            assert.equal(after.sendbox, before.sendbox + 1);
            assert.equal(await senderBalance(mailbox.address), 1);
            assert.equal(outbound.length, 1);
            assert.equal(outbound[0].href, "https://api.resend.com/emails");
        });
    });

    describe("POST /external/api/send_mail", () => {
        let mailbox;

        beforeEach(async () => {
            await admin("/admin/ip_blacklist/settings", {
                method: "POST",
                body: fingerprintSettings(),
            });
            mailbox = await createMailbox(`external${caseNumber}`);
        });

        for (const [label, fingerprint] of [
            ["an omitted x-fingerprint header", "omit"],
            ["an empty x-fingerprint header", ""],
            ["a whitespace-only x-fingerprint header", "   "],
        ]) {
            it(`rejects ${label} and does not send mail`, async () => {
                const before = await counts();
                const result = await call("/external/api/send_mail", {
                    method: "POST",
                    fingerprint,
                    body: {
                        token: mailbox.jwt,
                        ...MAIL,
                        to_mail: `dest${caseNumber}@${DOMAIN}`,
                    },
                });
                assertFingerprintDenied(result);
                await assertUnchanged(before, { [mailbox.address]: 2 });
            });
        }

        it("rejects a fingerprint that matches a saved pattern", async () => {
            const before = await counts();
            const result = await call("/external/api/send_mail", {
                method: "POST",
                fingerprint: BANNED_FINGERPRINT,
                body: {
                    token: mailbox.jwt,
                    ...MAIL,
                    to_mail: `dest${caseNumber}@${DOMAIN}`,
                },
            });
            assertFingerprintDenied(result);
            await assertUnchanged(before, { [mailbox.address]: 2 });
        });

        it("sends mail for a fingerprint that is not listed", async () => {
            const before = await counts();
            const result = await call("/external/api/send_mail", {
                method: "POST",
                fingerprint: OTHER_FINGERPRINT,
                body: {
                    token: mailbox.jwt,
                    ...MAIL,
                    to_mail: `dest${caseNumber}@${DOMAIN}`,
                },
            });
            assert.equal(result.status, 200);
            const after = await counts();
            assert.equal(after.sendbox, before.sendbox + 1);
            assert.equal(await senderBalance(mailbox.address), 1);
            assert.equal(outbound.length, 1);
            assert.equal(outbound[0].href, "https://api.resend.com/emails");
        });
    });
});
