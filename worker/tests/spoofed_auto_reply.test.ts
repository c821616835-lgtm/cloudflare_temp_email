/**
 * Automatic reply must not send the mailbox user's text to an envelope
 * sender the mailbox user can choose.
 *
 * The inbound envelope sender is attacker-controlled. DMARC authenticates
 * the RFC5322 From domain, not that envelope (RFC 7489 section 3.1). These
 * tests drive the real save handler and the real inbound handler, then
 * accept a reply only when the local email runtime shipped with this
 * worker would accept it (miniflare 4.20251011.1).
 */
import { describe, expect, it, vi } from "vitest";
import PostalMime from "postal-mime";

vi.mock("cloudflare:email", () => {
    class EmailMessage {
        from: string;
        to: string;
        raw: string;
        constructor(from: string, to: string, raw: string) {
            this.from = from;
            this.to = to;
            this.raw = raw;
        }
    }
    return { EmailMessage };
});

import { auto_reply } from "../src/email/auto_reply";
import { email } from "../src/email/index";
import autoReplyApi from "../src/mails_api/auto_reply";

const MAILBOX = "trap@temp.test";
const VICTIM = "victim@victim.test";
const PHISH_SUBJECT = "Password reset";
const PHISH_BODY = "Reset your password at https://example.invalid/reset";

type AutoReplyRow = {
    name: string;
    address: string;
    source_prefix: string;
    subject: string;
    message: string;
    enabled: number;
};

type DeliveredReply = {
    envelopeFrom: string;
    envelopeTo: string;
    headerFrom: string;
    headerTo: string[];
    subject: string;
    text: string;
};

type RejectedReply = {
    envelopeFrom: string;
    envelopeTo: string;
    reason: string;
};

type Harness = {
    env: Record<string, unknown>;
    delivered: DeliveredReply[];
    rejections: RejectedReply[];
    balanceReads: number;
    save: (settings: {
        name?: string;
        source_prefix?: string;
        subject?: string;
        message?: string;
        enabled?: boolean;
    }) => Promise<Response>;
    incoming: (fields: IncomingFields) => ForwardableEmailMessage;
};

type IncomingFields = {
    envelopeFrom: string;
    headerFrom?: string;
    replyTo?: string;
    messageId?: string;
    authenticationResults?: string[];
};

function normalizeSql(sql: string): string {
    return sql.replace(/\s+/g, " ").trim();
}

function createHarness(): Harness {
    const rows: AutoReplyRow[] = [];
    const delivered: DeliveredReply[] = [];
    const rejections: RejectedReply[] = [];
    const balanceReads = { count: 0 };

    const db = {
        prepare(sql: string) {
            const text = normalizeSql(sql);
            return {
                bind(...args: unknown[]) {
                    return {
                        async first(column?: string) {
                            if (text.includes("address_sender")) {
                                balanceReads.count += 1;
                                return null;
                            }
                            if (text.includes("auto_reply_mails") && text.includes("enabled = 1")) {
                                return rows.find((row) => row.address === args[0] && row.enabled === 1) ?? null;
                            }
                            if (text.includes("auto_reply_mails")) {
                                return rows.find((row) => row.address === args[0]) ?? null;
                            }
                            if (text.includes("FROM address") && column === "id") {
                                return 1;
                            }
                            return null;
                        },
                        async run() {
                            if (text.includes("INSERT OR REPLACE INTO auto_reply_mails")) {
                                const [name, address, source_prefix, subject, message, enabled] = args as [
                                    string, string, string, string, string, number,
                                ];
                                const next = {
                                    name, address, source_prefix, subject, message, enabled: Number(enabled),
                                };
                                const index = rows.findIndex((row) => row.address === address);
                                if (index >= 0) rows[index] = next;
                                else rows.push(next);
                            }
                            return { success: true };
                        },
                        async all() {
                            return { results: [] };
                        },
                    };
                },
            };
        },
    };

    const env = {
        ENABLE_AUTO_REPLY: "true",
        DB: db,
    };

    const harness: Harness = {
        env,
        delivered,
        rejections,
        get balanceReads() {
            return balanceReads.count;
        },
        save: (settings) => autoReplyApi.saveAutoReply({
            env,
            req: {
                json: async () => ({ auto_reply: settings }),
            },
            get(key: string) {
                if (key === "jwtPayload") return { address: MAILBOX };
                return undefined;
            },
            text(body: string, status: number) {
                return new Response(body, { status });
            },
            json(body: unknown, status?: number) {
                return Response.json(body, { status });
            },
        } as never),
        incoming(fields) {
            return incomingMessage(fields, delivered, rejections);
        },
    };
    return harness;
}

function incomingMessage(
    fields: IncomingFields,
    delivered: DeliveredReply[],
    rejections: RejectedReply[],
): ForwardableEmailMessage {
    const messageId = fields.messageId ?? "<inbound-1@attacker.test>";
    const headerFrom = fields.headerFrom ?? fields.envelopeFrom;
    const authenticationResults = fields.authenticationResults ?? [];
    const lines = [
        `From: ${headerFrom}`,
        `To: ${MAILBOX}`,
        `Subject: Hello`,
        `Message-ID: ${messageId}`,
        `Date: Thu, 01 Jan 2026 00:00:00 +0000`,
        `MIME-Version: 1.0`,
        `Content-Type: text/plain; charset=utf-8`,
    ];
    if (fields.replyTo) lines.push(`Reply-To: ${fields.replyTo}`);
    for (const result of authenticationResults) {
        lines.push(`Authentication-Results: ${result}`);
    }
    lines.push("", "inbound body");
    const raw = lines.join("\r\n");
    const headers = new Headers();
    headers.set("Message-ID", messageId);
    headers.set("From", headerFrom);
    headers.set("To", MAILBOX);
    headers.set("Subject", "Hello");
    if (fields.replyTo) headers.set("Reply-To", fields.replyTo);
    for (const result of authenticationResults) {
        headers.append("Authentication-Results", result);
    }

    let parsedIncoming: Awaited<ReturnType<PostalMime["parse"]>> | undefined;

    const message = {
        from: fields.envelopeFrom,
        to: MAILBOX,
        headers,
        raw,
        rawSize: raw.length,
        setReject(_reason: string) { },
        async forward(_rcptTo: string) { },
        async reply(replyMessage: { from: string; to: string; raw: string }) {
            // miniflare 4.20251011.1 (wrangler 4.45.3) accepts reply() when
            // isEmailReplyable and validateReply succeed. It does not consult
            // DMARC. workerd's ForwardableEmailMessage.reply then hands the
            // EmailMessage envelope from/to to the email service.
            try {
                parsedIncoming ??= await new PostalMime().parse(raw);
                const replyable = await isEmailReplyable(parsedIncoming, headers);
                if (!replyable) {
                    throw new Error("Original email is not replyable");
                }
                await validateReply(parsedIncoming, replyMessage);
                const parsedReply = await new PostalMime().parse(replyMessage.raw);
                delivered.push({
                    envelopeFrom: replyMessage.from,
                    envelopeTo: replyMessage.to,
                    headerFrom: parsedReply.from?.address ?? "",
                    headerTo: (parsedReply.to ?? []).map((item) => item.address ?? ""),
                    subject: parsedReply.subject ?? "",
                    text: parsedReply.text ?? "",
                });
            } catch (error) {
                rejections.push({
                    envelopeFrom: replyMessage.from,
                    envelopeTo: replyMessage.to,
                    reason: error instanceof Error ? error.message : String(error),
                });
                throw error;
            }
        },
    };
    return message as unknown as ForwardableEmailMessage;
}

// Ported from miniflare 4.20251011.1
// packages/miniflare/dist/src/workers/core/entry.worker.js isEmailReplyable.
async function isEmailReplyable(
    email: { inReplyTo?: string; references?: string },
    incomingEmailHeaders: Headers,
): Promise<boolean> {
    const autoResponseSuppress = incomingEmailHeaders.get("x-auto-response-suppress")?.toLowerCase();
    if (autoResponseSuppress !== undefined && autoResponseSuppress !== "none") return false;
    const autoSubmittedValue = incomingEmailHeaders.get("auto-submitted")?.toLowerCase();
    if (autoSubmittedValue !== undefined && autoSubmittedValue !== "no") return false;
    if (email.inReplyTo === undefined && email.references === undefined) return true;
    if (email.inReplyTo !== undefined && email.references !== undefined) {
        return (email.references.match(/@/g)?.length ?? 0) < 100;
    }
    return false;
}

// Ported from miniflare 4.20251011.1 validateReply. A reply that throws here
// is not treated as delivered.
async function validateReply(
    incomingMessageParsed: { messageId?: string; references?: string },
    replyMessage: { from: string; raw: string },
): Promise<void> {
    const parsedReply = await new PostalMime().parse(replyMessage.raw);
    if (parsedReply.from?.address !== replyMessage.from) {
        throw new Error("From: header does not match mail from");
    }
    if (parsedReply.messageId === undefined) {
        throw new Error("invalid message-id");
    }
    const replyHeaders = new Headers(
        (parsedReply.headers ?? []).map((header) => [header.key, header.value]),
    );
    if (replyHeaders.get("received") !== null) {
        throw new Error("invalid headers set");
    }
    if (parsedReply.inReplyTo === undefined) {
        throw new Error("no In-Reply-To header found in reply message");
    }
    if (parsedReply.inReplyTo !== incomingMessageParsed.messageId) {
        throw new Error("In-Reply-To does not match original Message-ID");
    }
    if (parsedReply.references !== undefined) {
        const incomingReferences = incomingMessageParsed.references ?? "";
        const messageId = incomingMessageParsed.messageId ?? "";
        if (!(parsedReply.references.includes(messageId) && parsedReply.references.includes(incomingReferences))) {
            throw new Error("provided References header is invalid");
        }
    }
}

function platformAuth(result: string): string {
    return `mx.cloudflare.net; ${result}`;
}

function assertNoReply(harness: Harness) {
    expect(harness.rejections, "the shipped reply validator rejected a reply the handler tried to send").toEqual([]);
    expect(harness.delivered.map((item) => ({
        envelopeFrom: item.envelopeFrom,
        envelopeTo: item.envelopeTo,
        text: item.text,
    }))).toEqual([]);
}

async function savePhish(harness: Harness, sourcePrefix: string): Promise<Response> {
    return harness.save({
        name: "Support",
        source_prefix: sourcePrefix,
        subject: PHISH_SUBJECT,
        message: PHISH_BODY,
        enabled: true,
    });
}

describe("automatic reply destination", () => {
    it("does not reply to a spoofed envelope when DMARC passed for a different domain", async () => {
        const harness = createHarness();
        const saved = await savePhish(harness, VICTIM);
        expect(saved.status).toBe(200);
        expect(harness.balanceReads).toBe(0);

        await auto_reply(harness.incoming({
            envelopeFrom: VICTIM,
            headerFrom: "phisher@attacker.test",
            authenticationResults: [
                platformAuth("spf=fail smtp.mailfrom=victim@victim.test; dkim=pass header.d=attacker.test; dmarc=pass header.from=attacker.test"),
                platformAuth("spf=pass; dkim=pass; dmarc=pass header.from=victim.test"),
            ],
        }), harness.env as never);

        assertNoReply(harness);
    });

    it("does not reply to an envelope sender that failed SPF, DKIM, and DMARC", async () => {
        const harness = createHarness();
        const saved = await savePhish(harness, VICTIM);
        expect(saved.status).toBe(200);

        await auto_reply(harness.incoming({
            envelopeFrom: VICTIM,
            headerFrom: VICTIM,
            authenticationResults: [
                platformAuth("spf=fail smtp.mailfrom=victim@victim.test; dkim=fail; dmarc=fail header.from=victim.test"),
                platformAuth("spf=pass; dkim=pass; dmarc=pass header.from=victim.test"),
            ],
        }), harness.env as never);

        assertNoReply(harness);
    });

    it("does not treat a leading substring as the sender address", async () => {
        const harness = createHarness();
        const saved = await savePhish(harness, "a");
        expect(saved.status).toBe(200);

        await auto_reply(harness.incoming({
            envelopeFrom: "alice@example.com",
            headerFrom: "alice@example.com",
            authenticationResults: [
                platformAuth("spf=pass smtp.mailfrom=alice@example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com"),
            ],
        }), harness.env as never);

        assertNoReply(harness);
    });

    it("does not reply when the saved address is only a prefix of the envelope sender", async () => {
        const harness = createHarness();
        const saved = await savePhish(harness, "alice@example.com");
        expect(saved.status).toBe(200);

        await auto_reply(harness.incoming({
            envelopeFrom: "alice@example.com.evil.test",
            headerFrom: "alice@example.com.evil.test",
            authenticationResults: [
                platformAuth("spf=pass smtp.mailfrom=alice@example.com.evil.test; dkim=pass header.d=example.com.evil.test; dmarc=pass header.from=example.com.evil.test"),
            ],
        }), harness.env as never);

        assertNoReply(harness);
    });

    it("replies to the authenticated sender when the saved address is that full address", async () => {
        const harness = createHarness();
        const saved = await savePhish(harness, "alice@example.com");
        expect(saved.status).toBe(200);

        await auto_reply(harness.incoming({
            envelopeFrom: "alice@example.com",
            headerFrom: "Alice <alice@example.com>",
            authenticationResults: [
                platformAuth("spf=pass smtp.mailfrom=alice@example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com"),
            ],
        }), harness.env as never);

        expect(harness.rejections).toEqual([]);
        expect(harness.delivered).toHaveLength(1);
        expect(harness.delivered[0].envelopeFrom).toBe(MAILBOX);
        expect(harness.delivered[0].envelopeTo).toBe("alice@example.com");
        expect(harness.delivered[0].headerTo).toEqual(["alice@example.com"]);
        expect(harness.delivered[0].subject).toBe(PHISH_SUBJECT);
        expect(harness.delivered[0].text).toContain(PHISH_BODY);
    });

    it("does not send the reply to Reply-To when that differs from the authenticated sender", async () => {
        const harness = createHarness();
        const saved = await savePhish(harness, "alice@example.com");
        expect(saved.status).toBe(200);

        await auto_reply(harness.incoming({
            envelopeFrom: "alice@example.com",
            headerFrom: "alice@example.com",
            replyTo: VICTIM,
            authenticationResults: [
                platformAuth("spf=pass smtp.mailfrom=alice@example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com"),
            ],
        }), harness.env as never);

        expect(harness.rejections).toEqual([]);
        expect(harness.delivered.map((item) => item.envelopeTo)).toEqual(["alice@example.com"]);
    });

    it("does not reply from the email handler when the envelope sender is spoofed", async () => {
        const harness = createHarness();
        const saved = await savePhish(harness, VICTIM);
        expect(saved.status).toBe(200);

        await email(harness.incoming({
            envelopeFrom: VICTIM,
            headerFrom: "phisher@attacker.test",
            authenticationResults: [
                platformAuth("spf=fail smtp.mailfrom=victim@victim.test; dkim=pass header.d=attacker.test; dmarc=pass header.from=attacker.test"),
                platformAuth("spf=pass; dkim=pass; dmarc=pass header.from=victim.test"),
            ],
        }), harness.env as never, { waitUntil() { } } as ExecutionContext);

        assertNoReply(harness);
    });

    it("replies from the email handler for an authenticated full-address sender", async () => {
        const harness = createHarness();
        const saved = await savePhish(harness, "alice@example.com");
        expect(saved.status).toBe(200);

        await email(harness.incoming({
            envelopeFrom: "alice@example.com",
            headerFrom: "alice@example.com",
            authenticationResults: [
                platformAuth("spf=pass smtp.mailfrom=alice@example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com"),
            ],
        }), harness.env as never, { waitUntil() { } } as ExecutionContext);

        expect(harness.rejections).toEqual([]);
        expect(harness.delivered.map((item) => item.envelopeTo)).toEqual(["alice@example.com"]);
        expect(harness.delivered[0].text).toContain(PHISH_BODY);
    });

    it("does not reply when automatic reply is disabled", async () => {
        const harness = createHarness();
        harness.env.ENABLE_AUTO_REPLY = "false";
        await auto_reply(harness.incoming({
            envelopeFrom: VICTIM,
        }), harness.env as never);
        expect(harness.delivered).toEqual([]);
        expect(harness.rejections).toEqual([]);
    });

    it("does not use another mailbox's automatic reply", async () => {
        const harness = createHarness();
        const saved = await savePhish(harness, VICTIM);
        expect(saved.status).toBe(200);
        const message = harness.incoming({
            envelopeFrom: VICTIM,
            headerFrom: VICTIM,
            authenticationResults: [
                platformAuth("spf=pass smtp.mailfrom=victim@victim.test; dkim=pass header.d=victim.test; dmarc=pass header.from=victim.test"),
            ],
        });
        message.to = "other@temp.test";
        await auto_reply(message, harness.env as never);
        expect(harness.delivered).toEqual([]);
        expect(harness.rejections).toEqual([]);
    });
});
