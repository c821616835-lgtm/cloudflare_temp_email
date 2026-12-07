/**
 * Previously issued user tokens must stop working after a password change.
 *
 * These tests fail while a signed user token remains valid for its full
 * lifetime after the account password is overwritten. They pass once a
 * password change, including verified re-registration and an admin reset,
 * rejects that token on every user API that trusts it.
 *
 * Run from worker/:
 *   node --test security_tests/password_reset_revokes_user_tokens.test.mjs
 *
 * Passkey authenticate_response and the OAuth2 callback sign the same kind of
 * user token, but both need an external authenticator or identity provider,
 * so this file does not log in through those routes. There is no logout route.
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { unstable_dev } from "wrangler";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const ADMIN_AUTH = "placeholder-admin-auth";
const VERIFY_CODE = "placeholder-code";
const PASSWORD = "placeholder-password";
const NEXT_PASSWORD = "placeholder-password-next";
const ORIGIN = "http://example.test";

function sql(dbFile, query) {
    const out = execFileSync("sqlite3", ["-json", dbFile, query], {
        encoding: "utf8",
    });
    if (!out.trim()) return [];
    return JSON.parse(out);
}

function d1File(persistDir) {
    const dir = path.join(persistDir, "v3/d1/miniflare-D1DatabaseObject");
    const name = readdirSync(dir).find((entry) => entry.endsWith(".sqlite"));
    if (!name) throw new Error("local D1 database file was not created");
    return path.join(dir, name);
}

function putVerifyCode(persistDir, email) {
    execFileSync("pnpm", [
        "exec", "wrangler", "kv", "key", "put",
        "--binding", "KV",
        `temp-mail:${email}`,
        VERIFY_CODE,
        "--local",
        "--persist-to", persistDir,
        "--config", "security_tests/local-worker.toml",
    ], { cwd: ROOT, stdio: "pipe" });
}

async function boot() {
    const persistDir = mkdtempSync(path.join(tmpdir(), "cte-token-revocation-"));
    const worker = await unstable_dev(path.join(ROOT, "src/worker.ts"), {
        config: path.join(ROOT, "security_tests/local-worker.toml"),
        experimental: { disableExperimentalWarning: true, forceLocal: true },
        local: true,
        persistTo: persistDir,
        logLevel: "error",
        ip: "127.0.0.1",
    });
    return { worker, persistDir };
}

async function send(worker, urlPath, { method = "GET", token, accessToken, admin = false, bearer, json } = {}) {
    const headers = {};
    if (json !== undefined) headers["content-type"] = "application/json";
    if (token) headers["x-user-token"] = token;
    if (accessToken) headers["x-user-access-token"] = accessToken;
    if (admin) headers["x-admin-auth"] = ADMIN_AUTH;
    if (bearer) headers.authorization = `Bearer ${bearer}`;
    const response = await worker.fetch(`${ORIGIN}${urlPath}`, {
        method,
        headers,
        body: json === undefined ? undefined : JSON.stringify(json),
    });
    const text = await response.text();
    let body = text;
    try {
        body = JSON.parse(text);
    } catch {
        body = text;
    }
    return { status: response.status, body, text };
}

function safeText(text) {
    return String(text).replace(
        /[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
        "[redacted-token]"
    );
}

function assertOk(response, label) {
    assert.equal(
        response.status,
        200,
        `${label} failed with status ${response.status}: ${safeText(response.text)}`
    );
}

function tokenFrom(response, label) {
    assertOk(response, label);
    assert.equal(typeof response.body?.jwt, "string", `${label} did not return a token`);
    assert.ok(response.body.jwt.length > 0, `${label} returned an empty token`);
    return response.body.jwt;
}

async function register(worker, email, password) {
    const response = await send(worker, "/user_api/register", {
        method: "POST",
        json: { email, password, code: VERIFY_CODE },
    });
    assertOk(response, `register ${email}`);
}

async function login(worker, email, password) {
    return send(worker, "/user_api/login", {
        method: "POST",
        json: { email, password },
    });
}

async function createAddress(worker, name) {
    const response = await send(worker, "/admin/new_address", {
        method: "POST",
        admin: true,
        json: { name, domain: "example.test", enablePrefix: false },
    });
    assertOk(response, `create address ${name}`);
    assert.equal(typeof response.body?.address, "string");
    assert.equal(typeof response.body?.jwt, "string");
    return { address: response.body.address, addressToken: response.body.jwt };
}

async function bindAddress(worker, userToken, addressToken) {
    const response = await send(worker, "/user_api/bind_address", {
        method: "POST",
        token: userToken,
        bearer: addressToken,
    });
    assertOk(response, "bind address");
    return response;
}

function userIdOf(dbFile, email) {
    const rows = sql(dbFile, `SELECT id FROM users WHERE user_email = '${email}'`);
    assert.equal(rows.length, 1, `user row missing for ${email}`);
    return rows[0].id;
}

function addressIdOf(dbFile, address) {
    const rows = sql(dbFile, `SELECT id FROM address WHERE name = '${address}'`);
    assert.equal(rows.length, 1, `address row missing for ${address}`);
    return rows[0].id;
}

function boundUserId(dbFile, address) {
    const rows = sql(
        dbFile,
        `SELECT ua.user_id AS user_id FROM users_address ua
         JOIN address a ON a.id = ua.address_id
         WHERE a.name = '${address}'`
    );
    return rows.length ? rows[0].user_id : null;
}

async function prepareAccount(worker, dbFile, persistDir, tag) {
    const email = `${tag}@example.test`;
    putVerifyCode(persistDir, email);
    await register(worker, email, PASSWORD);
    const userToken = tokenFrom(await login(worker, email, PASSWORD), `login ${email}`);
    const userId = userIdOf(dbFile, email);
    const role = await send(worker, "/admin/user_roles", {
        method: "POST",
        admin: true,
        json: { user_id: userId, role_text: "admin" },
    });
    assertOk(role, `assign role ${email}`);

    const primary = await createAddress(worker, `${tag}box`);
    await bindAddress(worker, userToken, primary.addressToken);
    const primaryId = addressIdOf(dbFile, primary.address);
    const marker = `inbox-marker-${tag}`;
    sql(
        dbFile,
        `INSERT INTO raw_mails (message_id, source, address, raw)
         VALUES ('${tag}-keep', 'test', '${primary.address}', '${marker}')`
    );
    sql(
        dbFile,
        `INSERT INTO raw_mails (message_id, source, address, raw)
         VALUES ('${tag}-drop', 'test', '${primary.address}', '${marker}-drop')`
    );
    const dropMail = sql(
        dbFile,
        `SELECT id FROM raw_mails WHERE message_id = '${tag}-drop'`
    )[0];

    const unbound = await createAddress(worker, `${tag}free`);
    const unbindTarget = await createAddress(worker, `${tag}unbind`);
    await bindAddress(worker, userToken, unbindTarget.addressToken);
    const transferTarget = await createAddress(worker, `${tag}xfer`);
    await bindAddress(worker, userToken, transferTarget.addressToken);
    const jwtTarget = await createAddress(worker, `${tag}jwt`);
    await bindAddress(worker, userToken, jwtTarget.addressToken);

    sql(
        dbFile,
        `INSERT INTO user_passkeys (user_id, passkey_name, passkey_id, passkey, counter)
         VALUES (${userId}, 'placeholder-passkey-rename', '${tag}-rename', '{"id":"placeholder"}', 0)`
    );
    sql(
        dbFile,
        `INSERT INTO user_passkeys (user_id, passkey_name, passkey_id, passkey, counter)
         VALUES (${userId}, 'placeholder-passkey-delete', '${tag}-delete', '{"id":"placeholder"}', 0)`
    );

    const settings = await send(worker, "/user_api/settings", { token: userToken });
    assertOk(settings, `settings ${email}`);
    assert.equal(typeof settings.body?.access_token, "string", "settings did not issue an access token");

    const roleAddress = await send(worker, "/api/new_address", {
        method: "POST",
        token: userToken,
        json: { name: `${tag}roleok`, domain: "role.example.test" },
    });
    assertOk(roleAddress, `role domain address before password change ${email}`);

    return {
        email,
        userId,
        userToken,
        accessToken: settings.body.access_token,
        primary,
        primaryId,
        marker,
        dropMailId: dropMail.id,
        unbound,
        unbindTarget,
        transferTarget,
        jwtTarget,
    };
}

function record(failures, label, ok, detail) {
    if (!ok) failures.push(detail ? `${label}: ${detail}` : label);
}

async function assertRevoked(worker, dbFile, account, failures, label) {
    const forbidden = [account.marker, account.primary.address, account.email];
    const rejected = (name, response) => {
        const leaked = forbidden.some((value) => response.text.includes(value));
        record(
            failures,
            `${label} ${name}`,
            response.status === 401 && !leaked,
            `status ${response.status}${leaked ? " and response included account data" : ""}`
        );
    };

    rejected("list bound mailboxes", await send(worker, "/user_api/bind_address", {
        token: account.userToken,
    }));
    rejected("read mailbox mail", await send(
        worker,
        "/user_api/mails?limit=10&offset=0",
        { token: account.userToken }
    ));
    rejected("read account settings", await send(worker, "/user_api/settings", {
        token: account.userToken,
    }));
    rejected("list passkeys", await send(worker, "/user_api/passkey", {
        token: account.userToken,
    }));
    rejected("mint mailbox credential", await send(
        worker,
        `/user_api/bind_address_jwt/${account.jwtTarget && addressIdOf(dbFile, account.jwtTarget.address)}`,
        { token: account.userToken }
    ));

    const adminList = await send(worker, "/admin/users?limit=10&offset=0", {
        accessToken: account.accessToken,
    });
    record(
        failures,
        `${label} admin access token`,
        adminList.status === 401 && !adminList.text.includes(account.email),
        `status ${adminList.status}`
    );

    sql(
        dbFile,
        `UPDATE address SET updated_at = '2000-01-01 00:00:00' WHERE name = '${account.primary.address}'`
    );
    rejected("settings side effect", await send(worker, "/user_api/settings", {
        token: account.userToken,
    }));
    const updatedAt = sql(
        dbFile,
        `SELECT updated_at FROM address WHERE name = '${account.primary.address}'`
    )[0]?.updated_at;
    record(
        failures,
        `${label} settings must not touch mailbox rows`,
        updatedAt === "2000-01-01 00:00:00",
        `updated_at became ${updatedAt}`
    );

    const freeId = addressIdOf(dbFile, account.unbound.address);
    const bindResponse = await send(worker, "/user_api/bind_address", {
        method: "POST",
        token: account.userToken,
        bearer: account.unbound.addressToken,
    });
    rejected("bind mailbox", bindResponse);
    record(
        failures,
        `${label} bind must not insert a binding`,
        boundUserId(dbFile, account.unbound.address) === null,
        `address ${freeId} was bound`
    );

    const deleteResponse = await send(worker, `/user_api/mails/${account.dropMailId}`, {
        method: "DELETE",
        token: account.userToken,
    });
    rejected("delete mail", deleteResponse);
    const mailLeft = sql(dbFile, `SELECT id FROM raw_mails WHERE id = ${Number(account.dropMailId)}`);
    record(failures, `${label} delete must leave the mail row`, mailLeft.length === 1, "mail row was removed");

    const unbindId = addressIdOf(dbFile, account.unbindTarget.address);
    const unbindResponse = await send(worker, "/user_api/unbind_address", {
        method: "POST",
        token: account.userToken,
        json: { address_id: unbindId },
    });
    rejected("unbind mailbox", unbindResponse);
    record(
        failures,
        `${label} unbind must keep the binding`,
        boundUserId(dbFile, account.unbindTarget.address) === account.userId,
        "binding was removed"
    );

    const renameResponse = await send(worker, "/user_api/passkey/rename", {
        method: "POST",
        token: account.userToken,
        json: { passkey_id: `${account.email.split("@")[0]}-rename`, passkey_name: "renamed-by-old-token" },
    });
    rejected("rename passkey", renameResponse);
    const passkeyName = sql(
        dbFile,
        `SELECT passkey_name FROM user_passkeys WHERE passkey_id = '${account.email.split("@")[0]}-rename'`
    )[0]?.passkey_name;
    record(
        failures,
        `${label} rename must leave the passkey name`,
        passkeyName === "placeholder-passkey-rename",
        `name became ${passkeyName}`
    );

    const deleteKey = await send(
        worker,
        `/user_api/passkey/${account.email.split("@")[0]}-delete`,
        { method: "DELETE", token: account.userToken }
    );
    rejected("delete passkey", deleteKey);
    const passkeyLeft = sql(
        dbFile,
        `SELECT passkey_id FROM user_passkeys WHERE passkey_id = '${account.email.split("@")[0]}-delete'`
    );
    record(failures, `${label} delete passkey must leave the row`, passkeyLeft.length === 1, "passkey row was removed");

    const transferId = addressIdOf(dbFile, account.transferTarget.address);
    const transferResponse = await send(worker, "/user_api/transfer_address", {
        method: "POST",
        token: account.userToken,
        json: { address_id: transferId, target_user_email: "transfer-target@example.test" },
    });
    rejected("transfer mailbox", transferResponse);
    record(
        failures,
        `${label} transfer must keep the mailbox on the original account`,
        boundUserId(dbFile, account.transferTarget.address) === account.userId,
        "mailbox moved"
    );

    const roleName = `adm${account.email.split("@")[0]}rolenew@role.example.test`;
    const roleResponse = await send(worker, "/api/new_address", {
        method: "POST",
        token: account.userToken,
        json: { name: `${account.email.split("@")[0]}rolenew`, domain: "role.example.test" },
    });
    const roleRows = sql(dbFile, `SELECT name FROM address WHERE name = '${roleName}'`);
    record(
        failures,
        `${label} role-domain address creation`,
        roleResponse.status !== 200 && roleRows.length === 0,
        `status ${roleResponse.status}, rows ${roleRows.length}`
    );
}

async function assertFreshAccess(worker, account, password, failures, label) {
    const freshLogin = await login(worker, account.email, password);
    let freshToken = "";
    if (freshLogin.status !== 200 || typeof freshLogin.body?.jwt !== "string" || !freshLogin.body.jwt) {
        failures.push(`${label} login with the new password did not return a token (status ${freshLogin.status})`);
        return;
    }
    freshToken = freshLogin.body.jwt;
    if (freshToken === account.userToken) {
        failures.push(`${label} login after the password change returned the previous token`);
    }
    const listed = await send(worker, "/user_api/bind_address", { token: freshToken });
    const read = await send(worker, "/user_api/mails?limit=10&offset=0", { token: freshToken });
    record(
        failures,
        `${label} new token lists mailboxes`,
        listed.status === 200 && listed.text.includes(account.primary.address),
        `status ${listed.status}`
    );
    record(
        failures,
        `${label} new token reads mail`,
        read.status === 200 && read.text.includes(account.marker),
        `status ${read.status}`
    );
}

test("password changes revoke previously issued user tokens", { timeout: 120000 }, async () => {
    const { worker, persistDir } = await boot();
    const failures = [];
    try {
        const init = await send(worker, "/admin/db_initialize", { method: "POST", admin: true });
        assertOk(init, "initialize database");
        const saved = await send(worker, "/admin/user_settings", {
            method: "POST",
            admin: true,
            json: {
                enable: true,
                enableMailVerify: true,
                verifyMailSender: "verify@example.test",
                maxAddressCount: 20,
            },
        });
        assertOk(saved, "enable verified registration");
        const dbFile = d1File(persistDir);

        const target = await send(worker, "/admin/users", {
            method: "POST",
            admin: true,
            json: { email: "transfer-target@example.test", password: PASSWORD },
        });
        assertOk(target, "create transfer target");

        const verified = await prepareAccount(worker, dbFile, persistDir, "verified");
        putVerifyCode(persistDir, verified.email);
        await register(worker, verified.email, NEXT_PASSWORD);
        const oldVerifiedLogin = await login(worker, verified.email, PASSWORD);
        record(
            failures,
            "verified registration rejects the previous password",
            oldVerifiedLogin.status === 400 && typeof oldVerifiedLogin.body?.jwt !== "string",
            `status ${oldVerifiedLogin.status}`
        );
        await assertRevoked(worker, dbFile, verified, failures, "after verified registration");
        await assertFreshAccess(worker, verified, NEXT_PASSWORD, failures, "after verified registration");

        const adminReset = await prepareAccount(worker, dbFile, persistDir, "adminreset");
        const reset = await send(worker, `/admin/users/${adminReset.userId}/reset_password`, {
            method: "POST",
            admin: true,
            json: { password: NEXT_PASSWORD },
        });
        assertOk(reset, "admin reset password");
        const oldAdminLogin = await login(worker, adminReset.email, PASSWORD);
        record(
            failures,
            "admin reset rejects the previous password",
            oldAdminLogin.status === 400 && typeof oldAdminLogin.body?.jwt !== "string",
            `status ${oldAdminLogin.status}`
        );
        await assertRevoked(worker, dbFile, adminReset, failures, "after admin reset");
        await assertFreshAccess(worker, adminReset, NEXT_PASSWORD, failures, "after admin reset");

        const bystander = await prepareAccount(worker, dbFile, persistDir, "bystander");
        const bystanderList = await send(worker, "/user_api/bind_address", { token: bystander.userToken });
        const bystanderRead = await send(worker, "/user_api/mails?limit=10&offset=0", {
            token: bystander.userToken,
        });
        record(
            failures,
            "unrelated account token still lists its mailboxes",
            bystanderList.status === 200 && bystanderList.text.includes(bystander.primary.address),
            `status ${bystanderList.status}`
        );
        record(
            failures,
            "unrelated account token still reads its mail",
            bystanderRead.status === 200 && bystanderRead.text.includes(bystander.marker),
            `status ${bystanderRead.status}`
        );
    } finally {
        await worker.stop();
    }
    assert.deepEqual(failures, []);
});
