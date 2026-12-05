/**
 * Inbound sender blocklist must reject envelope senders that differ from a
 * configured block entry only by letter case, and must do so before the
 * message is stored or forwarded.
 *
 * The envelope string is the SMTP MAIL FROM value. Miniflare (wrangler
 * 4.45.3, miniflare 4.20251011.1) copies the `from` parameter onto
 * ForwardableEmailMessage.from with no case fold
 * (packages/miniflare/src/workers/core/email.ts). workerd copies
 * IncomingEmail.mailFrom into that property the same way
 * (src/workerd/api/email.c++, ForwardableEmailMessage constructor). These
 * tests pass that string straight into the worker's email() handler.
 *
 * These tests fail while the case-sensitive includes() checks in
 * worker/src/email/black_list.ts are in place.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { CONSTANTS } from "../src/constants";
import { email } from "../src/email/index";

const RECIPIENT = "inbox@temp.test";
const FORWARD_TO = "ops@forward.test";

type StoredMail = { source: string; address: string; raw: string; messageId: string | null };

type Delivery = {
    message: ForwardableEmailMessage;
    rejected: () => string | undefined;
    forwarded: () => string[];
    stored: () => StoredMail[];
};

function rawMessage(from: string): string {
    return [
        `From: ${from}`,
        `To: ${RECIPIENT}`,
        "Message-ID: <case-blocklist@temp.test>",
        "Subject: hello",
        "",
        "body",
        "",
    ].join("\r\n");
}

function kvWithSenderBlockList(entries: string[]): Bindings["KV"] {
    return {
        async get(key: string, type?: string) {
            if (key === CONSTANTS.EMAIL_KV_BLACK_LIST && type === "json") {
                return entries;
            }
            return null;
        },
    } as Bindings["KV"];
}

async function runEmail(from: string, env: Partial<Bindings>): Promise<Delivery> {
    const forwarded: string[] = [];
    let rejected: string | undefined;
    const stored: StoredMail[] = [];
    const raw = rawMessage(from);
    const db = {
        prepare(sql: string) {
            return {
                bind(...args: unknown[]) {
                    return {
                        async run() {
                            if (sql.startsWith("INSERT INTO raw_mails")) {
                                stored.push({
                                    source: String(args[0]),
                                    address: String(args[1]),
                                    raw: String(args[2]),
                                    messageId: (args[3] as string | null) ?? null,
                                });
                            }
                            return { success: true };
                        },
                        async first() {
                            return null;
                        },
                    };
                },
            };
        },
    };
    const message = {
        from,
        to: RECIPIENT,
        raw: new ReadableStream<Uint8Array>({
            start(controller) {
                controller.enqueue(new TextEncoder().encode(raw));
                controller.close();
            },
        }),
        rawSize: raw.length,
        headers: new Headers({ "Message-ID": "<case-blocklist@temp.test>" }),
        setReject(reason: string) {
            rejected = reason;
        },
        async forward(rcptTo: string) {
            forwarded.push(rcptTo);
        },
        async reply() {
            throw new Error("reply was not expected");
        },
    } as ForwardableEmailMessage;

    const boundEnv = {
        FORWARD_ADDRESS_LIST: [FORWARD_TO],
        ...env,
        DB: db,
    } as Bindings;

    await email(message, boundEnv, {} as ExecutionContext);
    return {
        message,
        rejected: () => rejected,
        forwarded: () => forwarded,
        stored: () => stored,
    };
}

function assertRejected(delivery: Delivery) {
    assert.deepEqual(
        {
            rejected: delivery.rejected() ?? null,
            stored: delivery.stored().map((mail) => mail.source),
            forwarded: delivery.forwarded(),
        },
        {
            rejected: "Reject from address",
            stored: [],
            forwarded: [],
        },
    );
}

function assertDelivered(delivery: Delivery, from: string) {
    assert.equal(delivery.rejected(), undefined);
    assert.equal(delivery.stored().length, 1);
    assert.equal(delivery.stored()[0].source, from);
    assert.equal(delivery.stored()[0].address, RECIPIENT);
    assert.deepEqual(delivery.forwarded(), [FORWARD_TO]);
}

describe("inbound sender blocklist letter case", () => {
    it("rejects an envelope sender that contains an env BLACK_LIST entry as written", async () => {
        const delivery = await runEmail("user@spam.example", {
            BLACK_LIST: "spam.example",
            KV: kvWithSenderBlockList([]),
        });
        assertRejected(delivery);
    });

    it("rejects an env BLACK_LIST domain when only the envelope domain case differs", async () => {
        const delivery = await runEmail("user@Spam.Example", {
            BLACK_LIST: "spam.example",
            KV: kvWithSenderBlockList([]),
        });
        assertRejected(delivery);
    });

    it("rejects an env BLACK_LIST local-part when only the local-part case differs", async () => {
        const delivery = await runEmail("Blocked.User@spam.example", {
            BLACK_LIST: "blocked.user@spam.example",
            KV: kvWithSenderBlockList([]),
        });
        assertRejected(delivery);
    });

    it("rejects when the env BLACK_LIST entry itself uses different case than the envelope", async () => {
        const delivery = await runEmail("user@spam.example", {
            BLACK_LIST: "Spam.Example",
            KV: kvWithSenderBlockList([]),
        });
        assertRejected(delivery);
    });

    it("rejects a later comma-separated env entry when the envelope case differs", async () => {
        const delivery = await runEmail("user@Spam.Example", {
            BLACK_LIST: "allowed.test,spam.example",
            KV: kvWithSenderBlockList([]),
        });
        assertRejected(delivery);
    });

    it("rejects the documented gov.cn suffix when the envelope domain case differs", async () => {
        const delivery = await runEmail("user@dept.GOV.CN", {
            BLACK_LIST: "gov.cn,edu.cn",
            KV: kvWithSenderBlockList([]),
        });
        assertRejected(delivery);
    });

    it("rejects a fully uppercased envelope against a lowercase env domain entry", async () => {
        const delivery = await runEmail("USER@SPAM.EXAMPLE", {
            BLACK_LIST: "spam.example",
            KV: kvWithSenderBlockList([]),
        });
        assertRejected(delivery);
    });

    it("rejects an admin KV sender blocklist entry when only the envelope case differs", async () => {
        const delivery = await runEmail("user@Spam.Example", {
            KV: kvWithSenderBlockList(["spam.example"]),
        });
        assertRejected(delivery);
    });

    it("rejects when the admin KV entry uses different case than the envelope", async () => {
        const delivery = await runEmail("blocked.user@spam.example", {
            KV: kvWithSenderBlockList(["Blocked.User@Spam.Example"]),
        });
        assertRejected(delivery);
    });

    it("rejects a KV local-part block when only the local-part case differs", async () => {
        const delivery = await runEmail("Blocked.User@spam.example", {
            KV: kvWithSenderBlockList(["blocked.user@spam.example"]),
        });
        assertRejected(delivery);
    });

    it("still checks the KV list when the env list does not match", async () => {
        const delivery = await runEmail("user@Spam.Example", {
            BLACK_LIST: "other.test",
            KV: kvWithSenderBlockList(["spam.example"]),
        });
        assertRejected(delivery);
    });

    it("stores and forwards mail that matches neither blocklist", async () => {
        const from = "user@allowed.test";
        const delivery = await runEmail(from, {
            BLACK_LIST: "spam.example",
            KV: kvWithSenderBlockList(["blocked.user@spam.example"]),
        });
        assertDelivered(delivery, from);
    });

    it("stores and forwards mail when both blocklists are empty", async () => {
        const from = "user@Spam.Example";
        const delivery = await runEmail(from, {
            BLACK_LIST: "",
            KV: kvWithSenderBlockList([]),
        });
        assertDelivered(delivery, from);
    });
});
