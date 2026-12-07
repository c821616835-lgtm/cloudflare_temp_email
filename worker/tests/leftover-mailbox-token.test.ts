import { createExecutionContext, env, SELF, waitOnExecutionContext } from "cloudflare:test";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import worker from "../src/worker";
import schemaSql from "../../db/schema.sql?raw";

/**
 * Spec for account deletion: a mailbox bearer token issued before the account
 * is removed must not keep reading, sending, or changing that mailbox.
 *
 * Run from worker/: pnpm test:mailbox-revocation
 *
 * Not covered here: S3 attachment routes (mails_api/s3_attachment.ts) call AWS
 * using the token address, and Telegram mail routes (telegram_api) need a bot
 * session. Both use the same address-name token and are left untested.
 */

const ADMIN_AUTH = "placeholder-admin-auth";
const USER_PASSWORD = "placeholder-user-password";
const MAILBOX_PASSWORD = "placeholder-mailbox-password";
const REVOKED = /invalid address credential|invalid address|unauthorized|no address/i;

type DbEnv = { DB: D1Database; KV: KVNamespace };
const dbEnv = env as unknown as DbEnv;

type Mailbox = {
    userId: number;
    userToken: string;
    address: string;
    addressId: number;
    mailboxToken: string;
};

function sqlStatements(sql: string): string[] {
    return sql
        .split(";")
        .map((statement) => statement.trim())
        .filter((statement) => statement.length > 0);
}

async function applySchema(): Promise<void> {
    for (const statement of sqlStatements(schemaSql)) {
        await dbEnv.DB.prepare(statement).run();
    }
    await dbEnv.DB.prepare(
        `INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)`
    ).bind(
        "user_settings",
        JSON.stringify({
            enable: true,
            enableMailVerify: false,
            maxAddressCount: 5,
        })
    ).run();
}

async function api(
    path: string,
    init: {
        method?: string;
        json?: unknown;
        mailboxToken?: string;
        userToken?: string;
        admin?: boolean;
    } = {}
): Promise<Response> {
    const headers = new Headers();
    if (init.json !== undefined) {
        headers.set("content-type", "application/json");
    }
    if (init.mailboxToken) {
        headers.set("authorization", `Bearer ${init.mailboxToken}`);
    }
    if (init.userToken) {
        headers.set("x-user-token", init.userToken);
    }
    if (init.admin) {
        headers.set("x-admin-auth", ADMIN_AUTH);
    }
    return SELF.fetch(`http://example.test${path}`, {
        method: init.method ?? (init.json !== undefined ? "POST" : "GET"),
        headers,
        body: init.json !== undefined ? JSON.stringify(init.json) : undefined,
    });
}

async function expectRevoked(response: Response, markers: string[] = []): Promise<string> {
    const body = await response.text();
    expect([400, 401, 403], body).toContain(response.status);
    expect(body).toMatch(REVOKED);
    for (const marker of markers) {
        expect(body).not.toContain(marker);
    }
    return body;
}

async function createBoundMailbox(localPart: string, userEmail: string): Promise<Mailbox> {
    const registered = await api("/user_api/register", {
        json: { email: userEmail, password: USER_PASSWORD },
    });
    expect(registered.status, await registered.clone().text()).toBe(200);

    const loggedIn = await api("/user_api/login", {
        json: { email: userEmail, password: USER_PASSWORD },
    });
    expect(loggedIn.status, await loggedIn.clone().text()).toBe(200);
    const userToken = (await loggedIn.json<{ jwt: string }>()).jwt;

    const created = await api("/api/new_address", {
        json: { name: localPart, domain: "example.test" },
    });
    expect(created.status, await created.clone().text()).toBe(200);
    const createdBody = await created.json<{ jwt: string; address: string }>();

    const addressId = await dbEnv.DB.prepare(
        `SELECT id FROM address WHERE name = ?`
    ).bind(createdBody.address).first<number>("id");
    const userId = await dbEnv.DB.prepare(
        `SELECT id FROM users WHERE user_email = ?`
    ).bind(userEmail).first<number>("id");
    expect(addressId).toBeTruthy();
    expect(userId).toBeTruthy();

    const bound = await api("/user_api/bind_address", {
        json: {},
        mailboxToken: createdBody.jwt,
        userToken,
    });
    expect(bound.status, await bound.clone().text()).toBe(200);

    const issued = await api(`/user_api/bind_address_jwt/${addressId}`, {
        userToken,
    });
    expect(issued.status, await issued.clone().text()).toBe(200);
    const mailboxToken = (await issued.json<{ jwt: string }>()).jwt;

    return {
        userId: userId as number,
        userToken,
        address: createdBody.address,
        addressId: addressId as number,
        mailboxToken,
    };
}

async function deleteUser(userId: number): Promise<void> {
    const response = await api(`/admin/users/${userId}`, {
        method: "DELETE",
        admin: true,
    });
    expect(response.status, await response.clone().text()).toBe(200);
    const user = await dbEnv.DB.prepare(
        `SELECT id FROM users WHERE id = ?`
    ).bind(userId).first("id");
    const link = await dbEnv.DB.prepare(
        `SELECT id FROM users_address WHERE user_id = ?`
    ).bind(userId).first("id");
    expect(user).toBeNull();
    expect(link).toBeNull();
}

async function deliverMail(to: string, marker: string): Promise<string | null> {
    const raw = [
        "From: sender@outside.test",
        `To: ${to}`,
        `Subject: ${marker}`,
        `Message-ID: <${marker}@outside.test>`,
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
        "",
        marker,
    ].join("\r\n");
    const bytes = new TextEncoder().encode(raw);
    let rejected: string | null = null;
    const message = {
        from: "sender@outside.test",
        to,
        raw: new ReadableStream<Uint8Array>({
            start(controller) {
                controller.enqueue(bytes);
                controller.close();
            },
        }),
        rawSize: bytes.byteLength,
        headers: new Headers({ "Message-ID": `<${marker}@outside.test>` }),
        setReject(reason: string) {
            rejected = reason;
        },
        forward: async () => {},
        reply: async () => {},
    };
    const ctx = createExecutionContext();
    await worker.email(message as unknown as ForwardableEmailMessage, env, ctx);
    await waitOnExecutionContext(ctx);
    return rejected;
}

async function mailRaw(marker: string): Promise<string | null> {
    return dbEnv.DB.prepare(
        `SELECT raw FROM raw_mails WHERE raw LIKE ?`
    ).bind(`%${marker}%`).first<string>("raw");
}

async function senderBalance(address: string): Promise<number | null> {
    return dbEnv.DB.prepare(
        `SELECT balance FROM address_sender WHERE address = ?`
    ).bind(address).first<number>("balance");
}

describe("account deletion must cut off mailbox bearer tokens", () => {
    beforeAll(async () => {
        await applySchema();
    });

    afterEach(async () => {
        for (const table of [
            "raw_mails",
            "sendbox",
            "address_sender",
            "auto_reply_mails",
            "users_address",
            "user_roles",
            "address",
            "users",
        ]) {
            await dbEnv.DB.prepare(`DELETE FROM ${table}`).run();
        }
        const webhookKeys = await dbEnv.KV.list({ prefix: "temp-mail-webhook-user-settings:" });
        for (const key of webhookKeys.keys) {
            await dbEnv.KV.delete(key.name);
        }
    });

    it("reads mail with the mailbox token the account UI issued", async () => {
        const mailbox = await createBoundMailbox("alivebox", "alive@example.test");
        const marker = "inbox-marker-while-account-exists";
        const rejected = await deliverMail(mailbox.address, marker);
        expect(rejected).toBeNull();
        expect(await mailRaw(marker)).toContain(marker);

        const listed = await api(`/api/mails?limit=20&offset=0`, {
            mailboxToken: mailbox.mailboxToken,
        });
        expect(listed.status).toBe(200);
        expect(await listed.text()).toContain(marker);
    });

    it("rejects the saved mailbox token for mail that arrives after the account is deleted", async () => {
        const mailbox = await createBoundMailbox("revokedbox", "revoked@example.test");
        const beforeMarker = "inbox-marker-before-account-deletion";
        expect(await deliverMail(mailbox.address, beforeMarker)).toBeNull();
        const beforeList = await api(`/api/mails?limit=20&offset=0`, {
            mailboxToken: mailbox.mailboxToken,
        });
        expect(beforeList.status).toBe(200);
        expect(await beforeList.text()).toContain(beforeMarker);

        await deleteUser(mailbox.userId);

        const afterMarker = "inbox-marker-after-account-deletion";
        await deliverMail(mailbox.address, afterMarker);
        const stored = await mailRaw(afterMarker);
        const storedId = await dbEnv.DB.prepare(
            `SELECT id FROM raw_mails WHERE raw LIKE ?`
        ).bind(`%${afterMarker}%`).first<number>("id");

        await dbEnv.DB.prepare(
            `UPDATE address SET updated_at = '2000-01-01 00:00:00' WHERE name = ?`
        ).bind(mailbox.address).run();

        const listed = await api(`/api/mails?limit=20&offset=0`, {
            mailboxToken: mailbox.mailboxToken,
        });
        await expectRevoked(listed, [beforeMarker, afterMarker]);

        const updatedAt = await dbEnv.DB.prepare(
            `SELECT updated_at FROM address WHERE name = ?`
        ).bind(mailbox.address).first<string>("updated_at");
        if (updatedAt !== null && updatedAt !== undefined) {
            expect(updatedAt).toBe("2000-01-01 00:00:00");
        }

        if (storedId) {
            const one = await api(`/api/mail/${storedId}`, {
                mailboxToken: mailbox.mailboxToken,
            });
            await expectRevoked(one, [afterMarker]);
            expect(stored).toContain(afterMarker);
        }

        const viaAccount = await api(`/user_api/mails?limit=20&offset=0`, {
            userToken: mailbox.userToken,
        });
        expect(viaAccount.status).toBe(200);
        const accountBody = await viaAccount.text();
        expect(accountBody).not.toContain(beforeMarker);
        expect(accountBody).not.toContain(afterMarker);
    });

    it("rejects send and new send access for the saved mailbox token", async () => {
        const mailbox = await createBoundMailbox("sendbox", "sender@example.test");
        const granted = await api("/api/requset_send_mail_access", {
            method: "POST",
            mailboxToken: mailbox.mailboxToken,
        });
        expect(granted.status, await granted.clone().text()).toBe(200);
        expect(await senderBalance(mailbox.address)).toBe(5);

        const settings = await api("/api/settings", {
            mailboxToken: mailbox.mailboxToken,
        });
        expect(settings.status).toBe(200);
        expect(await settings.json<{ send_balance: number }>()).toMatchObject({
            send_balance: 5,
        });

        await deleteUser(mailbox.userId);
        const balanceAfterDelete = await senderBalance(mailbox.address);

        const payload = {
            from_name: "Revoked",
            to_name: "Other",
            to_mail: "other@outside.test",
            subject: "send-after-account-deletion",
            content: "send-after-account-deletion-body",
            is_html: false,
        };
        const sent = await api("/api/send_mail", {
            json: payload,
            mailboxToken: mailbox.mailboxToken,
        });
        await expectRevoked(sent, ["send-after-account-deletion"]);

        const external = await api("/external/api/send_mail", {
            json: { token: mailbox.mailboxToken, ...payload },
        });
        await expectRevoked(external, ["send-after-account-deletion"]);

        expect(await senderBalance(mailbox.address)).toBe(balanceAfterDelete);
        const sendbox = await dbEnv.DB.prepare(
            `SELECT id FROM sendbox WHERE address = ?`
        ).bind(mailbox.address).first("id");
        expect(sendbox).toBeNull();

        await dbEnv.DB.prepare(
            `DELETE FROM address_sender WHERE address = ?`
        ).bind(mailbox.address).run();
        const requested = await api("/api/requset_send_mail_access", {
            method: "POST",
            mailboxToken: mailbox.mailboxToken,
        });
        await expectRevoked(requested);
        expect(await senderBalance(mailbox.address)).toBeNull();
    });

    it("rejects mailbox changes and message deletion for the saved mailbox token", async () => {
        const mailbox = await createBoundMailbox("mutatebox", "mutate@example.test");
        const savedReply = await api("/api/auto_reply", {
            json: {
                auto_reply: {
                    name: "Box",
                    subject: "old-auto-reply",
                    message: "old-auto-reply-body",
                    source_prefix: "does-not-match",
                    enabled: true,
                },
            },
            mailboxToken: mailbox.mailboxToken,
        });
        expect(savedReply.status, await savedReply.clone().text()).toBe(200);

        const changedPassword = await api("/api/address_change_password", {
            json: { new_password: MAILBOX_PASSWORD },
            mailboxToken: mailbox.mailboxToken,
        });
        expect(changedPassword.status, await changedPassword.clone().text()).toBe(200);

        const loginBefore = await api("/api/address_login", {
            json: { email: mailbox.address, password: MAILBOX_PASSWORD },
        });
        expect(loginBefore.status, await loginBefore.clone().text()).toBe(200);

        await deleteUser(mailbox.userId);

        const marker = "mail-that-must-survive-revoked-delete";
        await deliverMail(mailbox.address, marker);
        const mailId = await dbEnv.DB.prepare(
            `SELECT id FROM raw_mails WHERE raw LIKE ?`
        ).bind(`%${marker}%`).first<number>("id");
        expect(mailId).toBeTruthy();

        const removed = await api(`/api/mails/${mailId}`, {
            method: "DELETE",
            mailboxToken: mailbox.mailboxToken,
        });
        await expectRevoked(removed);
        expect(await mailRaw(marker)).toContain(marker);

        const cleared = await api("/api/clear_inbox", {
            method: "DELETE",
            mailboxToken: mailbox.mailboxToken,
        });
        await expectRevoked(cleared);
        expect(await mailRaw(marker)).toContain(marker);

        await dbEnv.DB.prepare(
            `INSERT INTO sendbox (address, raw) VALUES (?, ?)`
        ).bind(mailbox.address, "sent-item-marker-after-deletion").run();
        const sendboxId = await dbEnv.DB.prepare(
            `SELECT id FROM sendbox WHERE address = ?`
        ).bind(mailbox.address).first<number>("id");
        const sendbox = await api(`/api/sendbox?limit=20&offset=0`, {
            mailboxToken: mailbox.mailboxToken,
        });
        await expectRevoked(sendbox, ["sent-item-marker-after-deletion"]);
        const removedSent = await api(`/api/sendbox/${sendboxId}`, {
            method: "DELETE",
            mailboxToken: mailbox.mailboxToken,
        });
        await expectRevoked(removedSent);
        const clearedSent = await api("/api/clear_sent_items", {
            method: "DELETE",
            mailboxToken: mailbox.mailboxToken,
        });
        await expectRevoked(clearedSent);
        const sentRaw = await dbEnv.DB.prepare(
            `SELECT raw FROM sendbox WHERE address = ?`
        ).bind(mailbox.address).first<string>("raw");
        expect(sentRaw).toContain("sent-item-marker-after-deletion");

        const reply = await api("/api/auto_reply", {
            json: {
                auto_reply: {
                    name: "Box",
                    subject: "replaced-auto-reply",
                    message: "replaced-auto-reply-body",
                    source_prefix: "does-not-match",
                    enabled: true,
                },
            },
            mailboxToken: mailbox.mailboxToken,
        });
        await expectRevoked(reply, ["replaced-auto-reply"]);
        const storedReply = await dbEnv.DB.prepare(
            `SELECT message FROM auto_reply_mails WHERE address = ?`
        ).bind(mailbox.address).first<string>("message");
        expect(storedReply ?? "").not.toContain("replaced-auto-reply");

        const webhook = await api("/api/webhook/settings", {
            json: {
                enabled: true,
                url: "https://webhook.example.test/revoked-mailbox-hook",
                method: "POST",
                headers: "{}",
                body: "{}",
            },
            mailboxToken: mailbox.mailboxToken,
        });
        await expectRevoked(webhook, ["revoked-mailbox-hook"]);
        const storedWebhook = await dbEnv.KV.get(
            `temp-mail-webhook-user-settings:${mailbox.address}`
        );
        expect(storedWebhook ?? "").not.toContain("revoked-mailbox-hook");

        const passwordAtRevocation = await dbEnv.DB.prepare(
            `SELECT password FROM address WHERE name = ?`
        ).bind(mailbox.address).first<string>("password");
        const passwordChange = await api("/api/address_change_password", {
            json: { new_password: "placeholder-replaced-mailbox-password" },
            mailboxToken: mailbox.mailboxToken,
        });
        await expectRevoked(passwordChange);
        const passwordAfter = await dbEnv.DB.prepare(
            `SELECT password FROM address WHERE name = ?`
        ).bind(mailbox.address).first<string>("password");
        expect(passwordAfter ?? null).toEqual(passwordAtRevocation ?? null);
        expect(passwordAfter ?? "").not.toBe("placeholder-replaced-mailbox-password");

        const loginAfter = await api("/api/address_login", {
            json: { email: mailbox.address, password: MAILBOX_PASSWORD },
        });
        expect(loginAfter.status).not.toBe(200);
        const loginBody = await loginAfter.text();
        expect(loginBody).not.toContain("jwt");

        const addressBefore = await dbEnv.DB.prepare(
            `SELECT id FROM address WHERE name = ?`
        ).bind(mailbox.address).first("id");
        const deleteAddress = await api("/api/delete_address", {
            method: "DELETE",
            mailboxToken: mailbox.mailboxToken,
        });
        const deleteBody = await deleteAddress.text();
        expect(deleteBody).not.toContain('"success":true');
        const addressAfter = await dbEnv.DB.prepare(
            `SELECT id FROM address WHERE name = ?`
        ).bind(mailbox.address).first("id");
        expect(addressAfter ?? null).toEqual(addressBefore ?? null);
        expect(await mailRaw(marker)).toContain(marker);
    });

    it("does not revoke a mailbox that belongs to a different account", async () => {
        const removed = await createBoundMailbox("removedbox", "removed@example.test");
        const kept = await createBoundMailbox("keptbox", "kept@example.test");
        const marker = "inbox-marker-for-kept-account";
        expect(await deliverMail(kept.address, marker)).toBeNull();

        await deleteUser(removed.userId);

        const listed = await api(`/api/mails?limit=20&offset=0`, {
            mailboxToken: kept.mailboxToken,
        });
        expect(listed.status).toBe(200);
        expect(await listed.text()).toContain(marker);
    });
});
