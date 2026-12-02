/**
 * Address transfer leaves the previous mailbox credential usable.
 *
 * These tests call the worker's register, login, create-address, bind,
 * transfer, and inbound-mail paths, then call the mailbox APIs with the
 * credential issued before the transfer. They fail while that credential
 * can still read or modify mail stored for the transferred name.
 *
 * Run from worker/:
 *   node --test regression/address_transfer_token.test.mjs
 */
import assert from "node:assert/strict";
import { readFile, rm } from "node:fs/promises";
import path from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { unstable_dev } from "wrangler";

const here = path.dirname(fileURLToPath(import.meta.url));
const workerDir = path.resolve(here, "..");
const schemaPath = path.resolve(workerDir, "../db/schema.sql");

const ATTACKER_EMAIL = "attacker@example.test";
const VICTIM_EMAIL = "victim@example.test";
const ACCOUNT_PASSWORD = "test-password";
const SENTINEL_UPDATED_AT = "2000-01-01 00:00:00";
const WEBHOOK_KEY_PREFIX = "temp-mail-webhook-user-settings";

let devServer;
let nameCounter = 0;

function redact(value) {
    return String(value).replace(
        /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g,
        "[redacted-credential]"
    );
}

async function request(pathname, { method = "GET", headers = {}, body, json } = {}) {
    const init = { method, headers: { ...headers } };
    if (json !== undefined) {
        init.headers["content-type"] = "application/json";
        init.body = JSON.stringify(json);
    } else if (body !== undefined) {
        init.body = body;
    }
    const response = await devServer.fetch(pathname, init);
    const text = await response.text();
    return { status: response.status, text };
}

function mailboxHeaders(credential) {
    return { authorization: `Bearer ${credential}` };
}

async function execSql(sql) {
    const statements = sql
        .split(";")
        .map((statement) => statement.trim())
        .filter((statement) => statement.length > 0);
    const response = await request("/__test/exec", { method: "POST", json: { statements } });
    assert.equal(response.status, 200, redact(response.text));
}

async function query(sql, params = []) {
    const response = await request("/__test/query", {
        method: "POST",
        json: { sql, params },
    });
    assert.equal(response.status, 200, redact(response.text));
    return JSON.parse(response.text);
}

async function deliverMail(address, marker) {
    const response = await request("/__test/email", {
        method: "POST",
        json: { address, marker },
    });
    assert.equal(response.status, 200, redact(response.text));
    const rows = await query(
        `SELECT id, raw FROM raw_mails WHERE address = ? AND raw LIKE ?`,
        [address, `%${marker}%`]
    );
    assert.equal(rows.results.length, 1, "inbound mail was not stored under the address name");
    return rows.results[0];
}

async function registerAndLogin(email) {
    const registered = await request("/user_api/register", {
        method: "POST",
        json: { email, password: ACCOUNT_PASSWORD },
    });
    assert.equal(registered.status, 200, redact(registered.text));
    const loggedIn = await request("/user_api/login", {
        method: "POST",
        json: { email, password: ACCOUNT_PASSWORD },
    });
    assert.equal(loggedIn.status, 200, redact(loggedIn.text));
    const body = JSON.parse(loggedIn.text);
    assert.equal(typeof body.jwt, "string");
    return body.jwt;
}

async function createBoundAddress(userCredential, localPart) {
    const created = await request("/api/new_address", {
        method: "POST",
        json: { name: localPart, domain: "example.test" },
    });
    assert.equal(created.status, 200, redact(created.text));
    const createdBody = JSON.parse(created.text);
    const address = createdBody.address;
    const createdCredential = createdBody.jwt;
    const addressRow = await query(`SELECT id FROM address WHERE name = ?`, [address]);
    assert.equal(addressRow.results.length, 1);
    const addressId = addressRow.results[0].id;
    const bound = await request("/user_api/bind_address", {
        method: "POST",
        headers: {
            ...mailboxHeaders(createdCredential),
            "x-user-token": userCredential,
        },
    });
    assert.equal(bound.status, 200, redact(bound.text));
    const issued = await request(`/user_api/bind_address_jwt/${addressId}`, {
        headers: { "x-user-token": userCredential },
    });
    assert.equal(issued.status, 200, redact(issued.text));
    const issuedBody = JSON.parse(issued.text);
    assert.equal(typeof issuedBody.jwt, "string");
    return { address, addressId, credential: issuedBody.jwt };
}

async function transferAddress(userCredential, addressId) {
    const transferred = await request("/user_api/transfer_address", {
        method: "POST",
        headers: { "x-user-token": userCredential },
        json: { address_id: addressId, target_user_email: VICTIM_EMAIL },
    });
    assert.equal(transferred.status, 200, redact(transferred.text));
}

async function currentAddressId(address) {
    const rows = await query(`SELECT id, updated_at FROM address WHERE name = ?`, [address]);
    assert.equal(rows.results.length, 1);
    return rows.results[0];
}

/**
 * Build a mailbox, give the attacker the credential the address screen
 * issues, then transfer the name to the victim. Mail arrives after that.
 */
async function transferredMailbox() {
    nameCounter += 1;
    const localPart = `box${nameCounter}`;
    const marker = `post-transfer-marker-${localPart}`;
    const mailbox = await createBoundAddress(attackerCredential, localPart);
    await transferAddress(attackerCredential, mailbox.addressId);
    const current = await currentAddressId(mailbox.address);
    assert.notEqual(current.id, mailbox.addressId);
    const mail = await deliverMail(mailbox.address, marker);
    await query(`UPDATE address SET updated_at = ? WHERE id = ?`, [SENTINEL_UPDATED_AT, current.id]);
    return {
        ...mailbox,
        marker,
        mailId: mail.id,
        newAddressId: current.id,
    };
}

function assertRejected(response, marker) {
    assert.ok(
        response.status === 400 || response.status === 401 || response.status === 403,
        `expected the previous credential to be rejected, got ${response.status} ${redact(response.text)}`
    );
    if (marker) {
        assert.equal(
            response.text.includes(marker),
            false,
            `previous credential could read mail that arrived after transfer: ${redact(response.text)}`
        );
    }
}

let attackerCredential;
let victimCredential;

before(async () => {
    await rm(path.join(here, ".wrangler"), { recursive: true, force: true });
    await rm(path.join(workerDir, ".wrangler"), { recursive: true, force: true });
    devServer = await unstable_dev(path.join(here, "harness.ts"), {
        config: path.join(here, "dev.toml"),
        persist: false,
        local: true,
        logLevel: "error",
        ip: "127.0.0.1",
        experimental: {
            disableExperimentalWarning: true,
            testMode: true,
            forceLocal: true,
            showInteractiveDevSession: false,
        },
    });
    const schema = await readFile(schemaPath, "utf8");
    await execSql(schema);
    await execSql(
        `INSERT INTO settings (key, value) VALUES ('user_settings', '{"enable":true,"enableMailVerify":false,"maxAddressCount":100}')`
    );
    attackerCredential = await registerAndLogin(ATTACKER_EMAIL);
    victimCredential = await registerAndLogin(VICTIM_EMAIL);
});

after(async () => {
    if (devServer) {
        await devServer.stop();
    }
});

test("previous credential cannot open mailbox settings after transfer", async () => {
    const mailbox = await transferredMailbox();
    const settings = await request("/api/settings", {
        headers: mailboxHeaders(mailbox.credential),
    });
    assertRejected(settings, mailbox.address);
});

test("previous credential cannot list mail that arrives after transfer", async () => {
    const mailbox = await transferredMailbox();
    const listed = await request(`/api/mails?limit=20&offset=0`, {
        headers: mailboxHeaders(mailbox.credential),
    });
    assertRejected(listed, mailbox.marker);
    const current = await currentAddressId(mailbox.address);
    assert.equal(current.updated_at, SENTINEL_UPDATED_AT);
    const stillThere = await query(`SELECT id FROM raw_mails WHERE id = ?`, [mailbox.mailId]);
    assert.equal(stillThere.results.length, 1);
});

test("previous credential cannot read one message that arrives after transfer", async () => {
    const mailbox = await transferredMailbox();
    const read = await request(`/api/mail/${mailbox.mailId}`, {
        headers: mailboxHeaders(mailbox.credential),
    });
    assertRejected(read, mailbox.marker);
});

test("previous credential cannot delete mail that arrives after transfer", async () => {
    const mailbox = await transferredMailbox();
    const deleted = await request(`/api/mails/${mailbox.mailId}`, {
        method: "DELETE",
        headers: mailboxHeaders(mailbox.credential),
    });
    const stillThere = await query(`SELECT id FROM raw_mails WHERE id = ?`, [mailbox.mailId]);
    assert.equal(stillThere.results.length, 1);
    assertRejected(deleted, mailbox.marker);
});

test("previous credential cannot clear the inbox after transfer", async () => {
    const mailbox = await transferredMailbox();
    const cleared = await request("/api/clear_inbox", {
        method: "DELETE",
        headers: mailboxHeaders(mailbox.credential),
    });
    const stillThere = await query(`SELECT id FROM raw_mails WHERE id = ?`, [mailbox.mailId]);
    assert.equal(stillThere.results.length, 1);
    assertRejected(cleared);
});

test("previous credential cannot list or delete sent mail after transfer", async () => {
    const mailbox = await transferredMailbox();
    await query(`INSERT INTO sendbox (address, raw) VALUES (?, ?)`, [
        mailbox.address,
        JSON.stringify({ subject: mailbox.marker }),
    ]);
    await query(`INSERT INTO sendbox (address, raw) VALUES (?, ?)`, [
        mailbox.address,
        JSON.stringify({ subject: `${mailbox.marker}-second` }),
    ]);
    const sent = await query(`SELECT id FROM sendbox WHERE address = ? ORDER BY id`, [mailbox.address]);
    const sentId = sent.results[0].id;
    const secondId = sent.results[1].id;
    const listed = await request("/api/sendbox?limit=20&offset=0", {
        headers: mailboxHeaders(mailbox.credential),
    });
    const deleted = await request(`/api/sendbox/${sentId}`, {
        method: "DELETE",
        headers: mailboxHeaders(mailbox.credential),
    });
    const cleared = await request("/api/clear_sent_items", {
        method: "DELETE",
        headers: mailboxHeaders(mailbox.credential),
    });
    const stillThere = await query(`SELECT id FROM sendbox WHERE id IN (?, ?) ORDER BY id`, [sentId, secondId]);
    assert.deepEqual(stillThere.results.map((row) => row.id), [sentId, secondId]);
    assertRejected(listed, mailbox.marker);
    assertRejected(deleted);
    assertRejected(cleared);
});

test("previous credential cannot delete the transferred address", async () => {
    const mailbox = await transferredMailbox();
    const deleted = await request("/api/delete_address", {
        method: "DELETE",
        headers: mailboxHeaders(mailbox.credential),
    });
    const current = await query(`SELECT id FROM address WHERE name = ?`, [mailbox.address]);
    assert.equal(current.results.length, 1);
    assert.equal(current.results[0].id, mailbox.newAddressId);
    const stillThere = await query(`SELECT id FROM raw_mails WHERE id = ?`, [mailbox.mailId]);
    assert.equal(stillThere.results.length, 1);
    assertRejected(deleted);
});

test("previous credential cannot request send access for the transferred address", async () => {
    const mailbox = await transferredMailbox();
    const requested = await request("/api/requset_send_mail_access", {
        method: "POST",
        headers: mailboxHeaders(mailbox.credential),
    });
    assertRejected(requested);
    const sender = await query(`SELECT address FROM address_sender WHERE address = ?`, [mailbox.address]);
    assert.equal(sender.results.length, 0);
});

test("previous credential cannot send mail as the transferred address", async () => {
    const mailbox = await transferredMailbox();
    await query(
        `INSERT INTO settings (key, value) VALUES ('verified_address_list', '["verified-recipient@example.test"]')`
        + ` ON CONFLICT(key) DO UPDATE SET value = excluded.value`
    );
    await query(`INSERT INTO address_sender (address, balance, enabled) VALUES (?, 5, 1)`, [mailbox.address]);
    await request("/__test/reset-send-count", { method: "POST" });
    const sent = await request("/api/send_mail", {
        method: "POST",
        headers: mailboxHeaders(mailbox.credential),
        json: {
            from_name: "Previous Owner",
            to_mail: "verified-recipient@example.test",
            to_name: "Recipient",
            subject: mailbox.marker,
            content: mailbox.marker,
            is_html: false,
        },
    });
    const external = await request("/external/api/send_mail", {
        method: "POST",
        json: {
            token: mailbox.credential,
            from_name: "Previous Owner",
            to_mail: "verified-recipient@example.test",
            to_name: "Recipient",
            subject: mailbox.marker,
            content: mailbox.marker,
            is_html: false,
        },
    });
    const balance = await query(`SELECT balance FROM address_sender WHERE address = ?`, [mailbox.address]);
    assert.equal(balance.results[0].balance, 5);
    const sendbox = await query(`SELECT id FROM sendbox WHERE address = ? AND raw LIKE ?`, [
        mailbox.address,
        `%${mailbox.marker}%`,
    ]);
    assert.equal(sendbox.results.length, 0);
    const sends = JSON.parse((await request("/__test/send-count")).text);
    assert.equal(sends.sends, 0);
    assert.equal(balance.results[0].balance, 5);
    assert.equal(sendbox.results.length, 0);
    assertRejected(sent, mailbox.marker);
    assertRejected(external, mailbox.marker);
});

test("previous credential cannot read or change auto-reply for the transferred address", async () => {
    const mailbox = await transferredMailbox();
    await query(
        `INSERT INTO auto_reply_mails (name, address, source_prefix, subject, message, enabled) VALUES (?, ?, '', ?, ?, 1)`,
        ["owner", mailbox.address, mailbox.marker, "reply body"]
    );
    const read = await request("/api/auto_reply", {
        headers: mailboxHeaders(mailbox.credential),
    });
    const saved = await request("/api/auto_reply", {
        method: "POST",
        headers: mailboxHeaders(mailbox.credential),
        json: {
            auto_reply: {
                name: "attacker",
                subject: "replaced-subject",
                message: "replaced-message",
                enabled: true,
            },
        },
    });
    const row = await query(`SELECT subject, message FROM auto_reply_mails WHERE address = ?`, [mailbox.address]);
    assert.equal(row.results[0].subject, mailbox.marker);
    assert.equal(row.results[0].message, "reply body");
    assertRejected(read, mailbox.marker);
    assertRejected(saved);
});

test("previous credential cannot read or change webhook settings for the transferred address", async () => {
    const mailbox = await transferredMailbox();
    const key = `${WEBHOOK_KEY_PREFIX}:${mailbox.address}`;
    const victimSettings = JSON.stringify({
        enabled: true,
        url: `https://webhook.example.test/${mailbox.marker}`,
        method: "POST",
        headers: "{}",
        body: "{}",
    });
    const stored = await request("/__test/kv-put", {
        method: "POST",
        json: { key, value: victimSettings },
    });
    assert.equal(stored.status, 200, redact(stored.text));
    const read = await request("/api/webhook/settings", {
        headers: mailboxHeaders(mailbox.credential),
    });
    const saved = await request("/api/webhook/settings", {
        method: "POST",
        headers: mailboxHeaders(mailbox.credential),
        json: {
            enabled: true,
            url: "https://attacker.example.test/collect",
            method: "POST",
            headers: "{}",
            body: "{}",
        },
    });
    const after = await request("/__test/kv-get?key=" + encodeURIComponent(key));
    assert.equal(JSON.parse(after.text).value, victimSettings);
    assertRejected(read, mailbox.marker);
    assertRejected(saved);
});

test("the address the credential names is rejected when transfer lands between lookup and use", async () => {
    nameCounter += 1;
    const localPart = `race${nameCounter}`;
    const marker = `race-marker-${localPart}`;
    const mailbox = await createBoundAddress(attackerCredential, localPart);
    await query(`INSERT INTO raw_mails (source, address, raw, message_id) VALUES (?, ?, ?, ?)`, [
        "notifier@example.test",
        mailbox.address,
        `existing ${marker}`,
        `<existing-${localPart}@example.test>`,
    ]);
    const existing = await query(`SELECT id FROM raw_mails WHERE address = ?`, [mailbox.address]);
    const existingId = existing.results[0].id;
    const armed = await request("/__test/arm", {
        method: "POST",
        json: {
            address: mailbox.address,
            marker,
            userToken: attackerCredential,
            addressId: mailbox.addressId,
            targetEmail: VICTIM_EMAIL,
        },
    });
    assert.equal(armed.status, 200, redact(armed.text));
    const listed = await request("/api/mails?limit=20&offset=0", {
        headers: mailboxHeaders(mailbox.credential),
    });
    const raceState = JSON.parse((await request("/__test/disarm", { method: "POST" })).text);
    assert.equal(raceState.fired, true, `transfer did not land before the mailbox statement: ${raceState.triggerSql}`);
    assert.equal(raceState.transferStatus, 200, redact(raceState.transferBody));
    const current = await currentAddressId(mailbox.address);
    assert.notEqual(current.id, mailbox.addressId);
    assert.equal(current.updated_at, SENTINEL_UPDATED_AT);
    assertRejected(listed, marker);
    const arrived = await query(`SELECT id FROM raw_mails WHERE address = ? AND raw LIKE ?`, [
        mailbox.address,
        `%${marker}%`,
    ]);
    assert.equal(arrived.results.length, 1);
    const previous = await query(`SELECT id FROM raw_mails WHERE id = ?`, [existingId]);
    assert.equal(previous.results.length, 1);
});

test("delete during a transfer does not remove mail from the address that was authorized", async () => {
    nameCounter += 1;
    const localPart = `racedelete${nameCounter}`;
    const marker = `race-delete-marker-${localPart}`;
    const mailbox = await createBoundAddress(attackerCredential, localPart);
    await query(`INSERT INTO raw_mails (source, address, raw, message_id) VALUES (?, ?, ?, ?)`, [
        "notifier@example.test",
        mailbox.address,
        `existing ${marker}`,
        `<existing-${localPart}@example.test>`,
    ]);
    const existing = await query(`SELECT id FROM raw_mails WHERE address = ?`, [mailbox.address]);
    const existingId = existing.results[0].id;
    await request("/__test/arm", {
        method: "POST",
        json: {
            address: mailbox.address,
            marker,
            userToken: attackerCredential,
            addressId: mailbox.addressId,
            targetEmail: VICTIM_EMAIL,
        },
    });
    const deleted = await request(`/api/mails/${existingId}`, {
        method: "DELETE",
        headers: mailboxHeaders(mailbox.credential),
    });
    const raceState = JSON.parse((await request("/__test/disarm", { method: "POST" })).text);
    assert.equal(raceState.fired, true, redact(raceState.triggerSql));
    assert.equal(raceState.transferStatus, 200, redact(raceState.transferBody));
    const remaining = await query(`SELECT id, raw FROM raw_mails WHERE address = ?`, [mailbox.address]);
    const raws = remaining.results.map((row) => row.raw).join("\n");
    assert.equal(remaining.results.some((row) => row.id === existingId), true);
    assert.equal(raws.includes(marker), true);
    assert.ok(remaining.results.length >= 2);
    assertRejected(deleted);
});

test("the new owner can read mail that arrives after the transfer", async () => {
    const mailbox = await transferredMailbox();
    const owned = await query(
        `SELECT a.id FROM address a JOIN users_address ua ON ua.address_id = a.id JOIN users u ON u.id = ua.user_id WHERE a.name = ? AND u.user_email = ?`,
        [mailbox.address, VICTIM_EMAIL]
    );
    assert.equal(owned.results.length, 1);
    const issued = await request(`/user_api/bind_address_jwt/${owned.results[0].id}`, {
        headers: { "x-user-token": victimCredential },
    });
    assert.equal(issued.status, 200, redact(issued.text));
    const credential = JSON.parse(issued.text).jwt;
    const listed = await request("/api/mails?limit=20&offset=0", {
        headers: mailboxHeaders(credential),
    });
    assert.equal(listed.status, 200, redact(listed.text));
    assert.equal(listed.text.includes(mailbox.marker), true);
});
