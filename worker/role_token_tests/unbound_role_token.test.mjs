/**
 * Authorization spec for role access tokens on outbound mail and address bind.
 *
 * A role access token is issued by GET /user_api/settings to the account that
 * holds the role. These tests attach that token to a different account's
 * mailbox credential or user session. They fail while the worker applies the
 * token's role without requiring the token's user to own the mailbox or to be
 * the signed-in account.
 *
 * The balance and enabled decision lives in sendMail before the transport
 * branch. The Resend branch is the transport these tests reach. The SMTP
 * branch (worker-mailer) and the Cloudflare Email verified-address branch
 * (SEND_MAIL) are the same decision and are not given separate doubles.
 *
 * Run from worker/: node --test --test-concurrency=1 role_token_tests/unbound_role_token.test.mjs
 */
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createRequire } from "node:module";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

const execFileAsync = promisify(execFile);
const requireFromWrangler = createRequire(import.meta.resolve("wrangler"));
const { Miniflare } = requireFromWrangler("miniflare");
const wranglerBin = path.join(
    path.dirname(requireFromWrangler.resolve("wrangler/package.json")),
    "bin/wrangler.js",
);

const workerDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DOMAIN = "example.test";
const ADMIN_HEADER = { "x-admin-auth": "test-admin-auth" };
const DEST = "dest@example.test";

const outbound = [];

async function outboundService(request) {
    const url = new URL(request.url);
    if (url.origin === "https://api.resend.com" && url.pathname === "/emails" && request.method === "POST") {
        const parsed = await request.json();
        outbound.push({
            from: parsed?.from ?? null,
            to: parsed?.to ?? null,
            subject: parsed?.subject ?? null,
        });
        return new Response(JSON.stringify({ id: "outbound-accepted" }), {
            status: 200,
            headers: { "content-type": "application/json" },
        });
    }
    return new Response("outbound not accepted", { status: 599 });
}

let mf;
let workDir;
let sequence = 0;

function nextId(prefix) {
    sequence += 1;
    return `${prefix}${sequence}`;
}

async function call(pathname, { method = "GET", headers = {}, body } = {}) {
    const response = await mf.dispatchFetch(`http://${DOMAIN}${pathname}`, {
        method,
        headers: {
            "content-type": "application/json",
            ...headers,
        },
        body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await response.text();
    let json = null;
    if (text) {
        try {
            json = JSON.parse(text);
        } catch {
            json = null;
        }
    }
    return { status: response.status, text, json };
}

async function createAddress(local) {
    const created = await call("/admin/new_address", {
        method: "POST",
        headers: ADMIN_HEADER,
        body: { name: local, domain: DOMAIN, enablePrefix: false },
    });
    if (created.status !== 200 || !created.json?.address || !created.json?.jwt) {
        throw new Error(`create address failed: ${created.status} ${created.text}`);
    }
    return { name: created.json.address, credential: created.json.jwt };
}

async function senderRow(address) {
    const listed = await call(
        `/admin/address_sender?address=${encodeURIComponent(address)}&limit=10&offset=0`,
        { headers: ADMIN_HEADER },
    );
    if (listed.status !== 200) {
        throw new Error(`list sender failed: ${listed.status} ${listed.text}`);
    }
    return listed.json?.results?.[0] ?? null;
}

async function setSender(address, credential, balance, enabled) {
    const requested = await call("/api/requset_send_mail_access", {
        method: "POST",
        headers: { authorization: `Bearer ${credential}` },
    });
    if (requested.status !== 200 && !requested.text.includes("Already requested")) {
        throw new Error(`request send access failed: ${requested.status} ${requested.text}`);
    }
    const row = await senderRow(address);
    if (!row) {
        throw new Error("sender row was not created");
    }
    const updated = await call("/admin/address_sender", {
        method: "POST",
        headers: ADMIN_HEADER,
        body: {
            address,
            address_id: row.id,
            balance,
            enabled,
        },
    });
    if (updated.status !== 200) {
        throw new Error(`update sender failed: ${updated.status} ${updated.text}`);
    }
    const after = await senderRow(address);
    const wantEnabled = enabled ? 1 : 0;
    if (!after || Number(after.balance) !== balance || Number(after.enabled) !== wantEnabled) {
        throw new Error(`sender left as balance=${after?.balance} enabled=${after?.enabled}`);
    }
    return after;
}

async function sentCount(address) {
    const listed = await call(
        `/admin/sendbox?address=${encodeURIComponent(address)}&limit=10&offset=0`,
        { headers: ADMIN_HEADER },
    );
    if (listed.status !== 200) {
        throw new Error(`list sendbox failed: ${listed.status} ${listed.text}`);
    }
    return Number(listed.json?.count ?? 0);
}

async function registerUser(role) {
    const local = nextId("user");
    const email = `${local}@${DOMAIN}`;
    const password = `test-password-${local}`;
    const registered = await call("/user_api/register", {
        method: "POST",
        body: { email, password },
    });
    if (registered.status !== 200) {
        throw new Error(`register failed: ${registered.status} ${registered.text}`);
    }
    const loggedIn = await call("/user_api/login", {
        method: "POST",
        body: { email, password },
    });
    if (loggedIn.status !== 200 || typeof loggedIn.json?.jwt !== "string") {
        throw new Error(`login failed: ${loggedIn.status} ${loggedIn.text}`);
    }
    const found = await call(
        `/admin/users?query=${encodeURIComponent(email)}&limit=10&offset=0`,
        { headers: ADMIN_HEADER },
    );
    const user = found.json?.results?.find((row) => row.user_email === email);
    if (!user?.id) {
        throw new Error(`user id missing: ${found.status} ${found.text}`);
    }
    if (role) {
        const assigned = await call("/admin/user_roles", {
            method: "POST",
            headers: ADMIN_HEADER,
            body: { user_id: user.id, role_text: role },
        });
        if (assigned.status !== 200) {
            throw new Error(`assign role failed: ${assigned.status} ${assigned.text}`);
        }
    }
    let roleToken = null;
    if (role) {
        const settings = await call("/user_api/settings", {
            headers: { "x-user-token": loggedIn.json.jwt },
        });
        if (settings.status !== 200 || typeof settings.json?.access_token !== "string") {
            throw new Error("settings did not issue a role access token");
        }
        roleToken = settings.json.access_token;
    }
    return {
        email,
        id: user.id,
        userToken: loggedIn.json.jwt,
        roleToken,
    };
}

async function bindAddress(user, mailbox, roleToken) {
    const headers = {
        "x-user-token": user.userToken,
        authorization: `Bearer ${mailbox.credential}`,
    };
    if (roleToken) {
        headers["x-user-access-token"] = roleToken;
    }
    return call("/user_api/bind_address", { method: "POST", headers });
}

async function boundNames(user) {
    const listed = await call("/user_api/bind_address", {
        headers: { "x-user-token": user.userToken },
    });
    if (listed.status !== 200) {
        throw new Error(`bind list failed: ${listed.status} ${listed.text}`);
    }
    return (listed.json?.results ?? []).map((row) => row.name);
}

function mailBody(subject) {
    return {
        from_name: "Test",
        to_mail: DEST,
        to_name: "Dest",
        subject,
        content: "hello",
        is_html: false,
    };
}

async function sendMail(mailbox, roleToken, subject) {
    outbound.length = 0;
    const headers = { authorization: `Bearer ${mailbox.credential}` };
    if (roleToken) {
        headers["x-user-access-token"] = roleToken;
    }
    const result = await call("/api/send_mail", {
        method: "POST",
        headers,
        body: mailBody(subject),
    });
    return { ...result, outbound: outbound.slice() };
}

function assertNotHandedOff(result, label) {
    assert.equal(
        result.outbound.length,
        0,
        `${label}: outbound request count ${result.outbound.length}, status ${result.status}`,
    );
    assert.notEqual(result.status, 200, `${label}: send returned success`);
}

describe("unbound role access token", { timeout: 120000 }, () => {
    before(async () => {
        workDir = await mkdtemp(path.join(tmpdir(), "role-token-"));
        const configPath = path.join(workerDir, "wrangler.unbound-role-token.toml");
        await writeFile(configPath, [
            'name = "role_token_test"',
            'main = "src/worker.ts"',
            'compatibility_date = "2025-04-01"',
            'compatibility_flags = ["nodejs_compat"]',
            "",
        ].join("\n"));
        try {
            await execFileAsync(process.execPath, [
                wranglerBin,
                "deploy",
                "--dry-run",
                "--outdir", workDir,
                "--minify", "false",
                "--config", configPath,
            ], { cwd: workerDir });
        } finally {
            await rm(configPath, { force: true });
        }
        mf = new Miniflare({
            name: "unbound-role-token",
            modules: true,
            scriptPath: path.join(workDir, "worker.js"),
            modulesRoot: workDir,
            compatibilityDate: "2025-04-01",
            compatibilityFlags: ["nodejs_compat"],
            d1Databases: ["DB"],
            d1Persist: path.join(workDir, "d1"),
            kvNamespaces: ["KV"],
            kvPersist: path.join(workDir, "kv"),
            bindings: {
                JWT_SECRET: "test-jwt-secret",
                DOMAINS: [DOMAIN],
                DEFAULT_DOMAINS: [DOMAIN],
                ADMIN_PASSWORDS: ["test-admin-auth"],
                ENABLE_USER_CREATE_EMAIL: true,
                DEFAULT_SEND_BALANCE: 0,
                NO_LIMIT_SEND_ROLE: "vip",
                USER_ROLES: [
                    { role: "vip", domains: [DOMAIN], prefix: "" },
                    { role: "plus", domains: [DOMAIN], prefix: "" },
                    { role: "member", domains: [DOMAIN], prefix: "" },
                ],
                RESEND_TOKEN: "test-resend-token",
            },
            outboundService,
        });
        const initialized = await call("/admin/db_initialize", {
            method: "POST",
            headers: ADMIN_HEADER,
        });
        if (initialized.status !== 200) {
            throw new Error(`db init failed: ${initialized.status} ${initialized.text}`);
        }
        const saved = await call("/admin/user_settings", {
            method: "POST",
            headers: ADMIN_HEADER,
            body: { enable: true, enableMailVerify: false, maxAddressCount: 1 },
        });
        if (saved.status !== 200) {
            throw new Error(`user settings failed: ${saved.status} ${saved.text}`);
        }
        const caps = await call("/admin/role_address_config", {
            method: "POST",
            headers: ADMIN_HEADER,
            body: {
                configs: {
                    vip: { maxAddressCount: 100 },
                    plus: { maxAddressCount: 2 },
                    member: { maxAddressCount: 1 },
                },
            },
        });
        if (caps.status !== 200) {
            throw new Error(`role caps failed: ${caps.status} ${caps.text}`);
        }
        const roles = await call("/admin/user_roles", { headers: ADMIN_HEADER });
        const names = (roles.json ?? []).map((role) => role.role);
        if (!names.includes("vip") || !names.includes("plus") || !names.includes("member")) {
            throw new Error(`roles not loaded: ${roles.status} ${roles.text}`);
        }
    });

    after(async () => {
        await mf?.dispose();
        if (workDir) {
            await rm(workDir, { recursive: true, force: true });
        }
    });

    test("a no-limit role token does not send for another account's empty mailbox", async () => {
        const vip = await registerUser("vip");
        const owner = await registerUser("member");
        const mailbox = await createAddress(nextId("empty"));
        const bound = await bindAddress(owner, mailbox);
        assert.equal(bound.status, 200, bound.text);
        await setSender(mailbox.name, mailbox.credential, 0, true);
        const beforeBalance = await senderRow(mailbox.name);

        const result = await sendMail(mailbox, vip.roleToken, "foreign-empty-balance");

        assertNotHandedOff(result, "foreign empty mailbox");
        assert.equal(await sentCount(mailbox.name), 0);
        const after = await senderRow(mailbox.name);
        assert.equal(Number(after.balance), Number(beforeBalance.balance));
        assert.equal(Number(after.enabled), Number(beforeBalance.enabled));
        assert.deepEqual(await boundNames(vip), []);
    });

    test("a no-limit role token does not send for a mailbox an administrator disabled", async () => {
        const vip = await registerUser("vip");
        const owner = await registerUser("member");
        const mailbox = await createAddress(nextId("disabled"));
        const bound = await bindAddress(owner, mailbox);
        assert.equal(bound.status, 200, bound.text);
        await setSender(mailbox.name, mailbox.credential, 10, false);

        const result = await sendMail(mailbox, vip.roleToken, "foreign-disabled");

        assertNotHandedOff(result, "foreign disabled mailbox");
        assert.equal(await sentCount(mailbox.name), 0);
        const after = await senderRow(mailbox.name);
        assert.equal(Number(after.balance), 10);
        assert.equal(Number(after.enabled), 0);
    });

    test("a no-limit role token does not skip the enabled flag on its own mailbox", async () => {
        const vip = await registerUser("vip");
        const mailbox = await createAddress(nextId("ownoff"));
        const bound = await bindAddress(vip, mailbox, vip.roleToken);
        assert.equal(bound.status, 200, bound.text);
        await setSender(mailbox.name, mailbox.credential, 10, false);

        const result = await sendMail(mailbox, vip.roleToken, "own-disabled");

        assertNotHandedOff(result, "own disabled mailbox");
        assert.equal(await sentCount(mailbox.name), 0);
        const after = await senderRow(mailbox.name);
        assert.equal(Number(after.balance), 10);
        assert.equal(Number(after.enabled), 0);
    });

    test("a no-limit role token does not send for a mailbox bound to nobody", async () => {
        const vip = await registerUser("vip");
        const mailbox = await createAddress(nextId("unbound"));
        await setSender(mailbox.name, mailbox.credential, 0, true);

        const result = await sendMail(mailbox, vip.roleToken, "unbound-mailbox");

        assertNotHandedOff(result, "unbound mailbox");
        assert.equal(await sentCount(mailbox.name), 0);
        assert.deepEqual(await boundNames(vip), []);
    });

    test("the same role token still sends for the role user's enabled mailbox with an empty balance", async () => {
        const vip = await registerUser("vip");
        const mailbox = await createAddress(nextId("ownok"));
        const bound = await bindAddress(vip, mailbox, vip.roleToken);
        assert.equal(bound.status, 200, bound.text);
        await setSender(mailbox.name, mailbox.credential, 0, true);

        const result = await sendMail(mailbox, vip.roleToken, "own-empty-enabled");

        assert.equal(result.status, 200, result.text);
        assert.equal(result.outbound.length, 1);
        assert.equal(result.outbound[0].from, `Test <${mailbox.name}>`);
        assert.equal(result.outbound[0].to, `Dest <${DEST}>`);
        assert.equal(result.outbound[0].subject, "own-empty-enabled");
        assert.equal(await sentCount(mailbox.name), 1);
        const after = await senderRow(mailbox.name);
        assert.equal(Number(after.balance), 0);
        assert.equal(Number(after.enabled), 1);
    });

    test("without a role token an enabled mailbox with balance can send and is debited", async () => {
        const owner = await registerUser("member");
        const mailbox = await createAddress(nextId("paid"));
        const bound = await bindAddress(owner, mailbox);
        assert.equal(bound.status, 200, bound.text);
        await setSender(mailbox.name, mailbox.credential, 1, true);

        const result = await sendMail(mailbox, null, "paid-send");

        assert.equal(result.status, 200, result.text);
        assert.equal(result.outbound.length, 1);
        assert.equal(result.outbound[0].from, `Test <${mailbox.name}>`);
        const after = await senderRow(mailbox.name);
        assert.equal(Number(after.balance), 0);
    });

    test("without a role token an empty balance is not handed to outbound mail", async () => {
        const mailbox = await createAddress(nextId("plainempty"));
        await setSender(mailbox.name, mailbox.credential, 0, true);

        const result = await sendMail(mailbox, null, "plain-empty");

        assertNotHandedOff(result, "plain empty mailbox");
        assert.equal(await sentCount(mailbox.name), 0);
    });

    test("a member role token does not skip the balance check on its own mailbox", async () => {
        const member = await registerUser("member");
        const mailbox = await createAddress(nextId("memberbox"));
        const bound = await bindAddress(member, mailbox, member.roleToken);
        assert.equal(bound.status, 200, bound.text);
        await setSender(mailbox.name, mailbox.credential, 0, true);

        const result = await sendMail(mailbox, member.roleToken, "member-empty");

        assertNotHandedOff(result, "member empty mailbox");
        assert.equal(await sentCount(mailbox.name), 0);
    });

    test("a tampered role token does not skip the balance check", async () => {
        const vip = await registerUser("vip");
        const mailbox = await createAddress(nextId("tamper"));
        const bound = await bindAddress(vip, mailbox, vip.roleToken);
        assert.equal(bound.status, 200, bound.text);
        await setSender(mailbox.name, mailbox.credential, 0, true);
        const chars = vip.roleToken.split("");
        const last = chars.length - 1;
        chars[last] = chars[last] === "a" ? "b" : "a";

        const result = await sendMail(mailbox, chars.join(""), "tampered-token");

        assertNotHandedOff(result, "tampered role token");
        assert.equal(await sentCount(mailbox.name), 0);
    });

    test("address settings do not report the no-limit balance for another account's mailbox", async () => {
        const vip = await registerUser("vip");
        const owner = await registerUser("member");
        const mailbox = await createAddress(nextId("setother"));
        const bound = await bindAddress(owner, mailbox);
        assert.equal(bound.status, 200, bound.text);
        await setSender(mailbox.name, mailbox.credential, 0, true);

        const shown = await call("/api/settings", {
            headers: {
                authorization: `Bearer ${mailbox.credential}`,
                "x-user-access-token": vip.roleToken,
            },
        });

        assert.equal(shown.status, 200, shown.text);
        assert.equal(shown.json?.send_balance, 0);
        assert.equal(shown.json?.address, mailbox.name);
    });

    test("address settings do not report the no-limit balance when send access is disabled", async () => {
        const vip = await registerUser("vip");
        const mailbox = await createAddress(nextId("setoff"));
        const bound = await bindAddress(vip, mailbox, vip.roleToken);
        assert.equal(bound.status, 200, bound.text);
        await setSender(mailbox.name, mailbox.credential, 10, false);

        const shown = await call("/api/settings", {
            headers: {
                authorization: `Bearer ${mailbox.credential}`,
                "x-user-access-token": vip.roleToken,
            },
        });

        assert.equal(shown.status, 200, shown.text);
        assert.equal(shown.json?.send_balance, 0);
    });

    test("address settings report the no-limit balance for the role user's enabled mailbox", async () => {
        const vip = await registerUser("vip");
        const mailbox = await createAddress(nextId("setok"));
        const bound = await bindAddress(vip, mailbox, vip.roleToken);
        assert.equal(bound.status, 200, bound.text);
        await setSender(mailbox.name, mailbox.credential, 0, true);

        const shown = await call("/api/settings", {
            headers: {
                authorization: `Bearer ${mailbox.credential}`,
                "x-user-access-token": vip.roleToken,
            },
        });

        assert.equal(shown.status, 200, shown.text);
        assert.equal(shown.json?.send_balance, 99999);
    });

    test("a higher role token does not raise another account's address cap", async () => {
        const plus = await registerUser("plus");
        const ordinary = await registerUser("member");
        const first = await createAddress(nextId("cap1"));
        const second = await createAddress(nextId("cap2"));
        const firstBind = await bindAddress(ordinary, first);
        assert.equal(firstBind.status, 200, firstBind.text);

        const secondBind = await bindAddress(ordinary, second, plus.roleToken);

        assert.notEqual(secondBind.status, 200, secondBind.text);
        assert.deepEqual(await boundNames(ordinary), [first.name]);
        assert.deepEqual(await boundNames(plus), []);
    });

    test("the signed-in role user's own address cap still applies to that user", async () => {
        const plus = await registerUser("plus");
        const mailboxes = [
            await createAddress(nextId("owncap")),
            await createAddress(nextId("owncap")),
            await createAddress(nextId("owncap")),
        ];
        const first = await bindAddress(plus, mailboxes[0], plus.roleToken);
        const second = await bindAddress(plus, mailboxes[1], plus.roleToken);
        assert.equal(first.status, 200, first.text);
        assert.equal(second.status, 200, second.text);

        const third = await bindAddress(plus, mailboxes[2], plus.roleToken);

        assert.notEqual(third.status, 200, third.text);
        const names = await boundNames(plus);
        assert.equal(names.length, 2);
        assert.ok(names.includes(mailboxes[0].name));
        assert.ok(names.includes(mailboxes[1].name));
        assert.equal(names.includes(mailboxes[2].name), false);
    });

    test("external send does not accept a foreign no-limit role token for an empty mailbox", async () => {
        const vip = await registerUser("vip");
        const owner = await registerUser("member");
        const mailbox = await createAddress(nextId("external"));
        const bound = await bindAddress(owner, mailbox);
        assert.equal(bound.status, 200, bound.text);
        await setSender(mailbox.name, mailbox.credential, 0, true);
        outbound.length = 0;

        const result = await call("/external/api/send_mail", {
            method: "POST",
            headers: { "x-user-access-token": vip.roleToken },
            body: {
                token: mailbox.credential,
                ...mailBody("external-foreign"),
            },
        });

        assert.equal(outbound.length, 0, `external outbound count ${outbound.length}`);
        assert.notEqual(result.status, 200, result.text);
        assert.equal(await sentCount(mailbox.name), 0);
    });
});
