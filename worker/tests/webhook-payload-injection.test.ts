/**
 * Webhook bodies must be JSON whose fields equal the delivered message.
 * These tests fail while String.replace still interprets dollar patterns
 * in sender-controlled mail fields.
 */
import assert from "node:assert/strict";
import http from "node:http";
import { after, before, test } from "node:test";
import { commonParseMail, sendWebhook, triggerWebhook } from "../src/common.ts";
import { email } from "../src/email/index.ts";
import { CONSTANTS } from "../src/constants.ts";
import { WebhookSettings, type WebhookMail } from "../src/models/index.ts";

const FRONTEND_URL = "https://mail.example";
const RECIPIENT = "victim@example.com";
const MESSAGE_ID = "<msg-1@example.com>";

const PATTERNS = [
    "Invoice $' tail",
    "Invoice $` tail",
    "Invoice $& tail",
    "Invoice $$ tail",
    "Invoice $1 tail",
    "say \"hi\" \\ path $' $$ $` $&",
];

type RecordedRequest = { url: string | undefined; body: string };

const recorded: RecordedRequest[] = [];
const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk) => {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });
    req.on("end", () => {
        recorded.push({
            url: req.url,
            body: Buffer.concat(chunks).toString("utf8"),
        });
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("ok");
    });
});

let baseUrl = "";

before(async () => {
    await new Promise<void>((resolve) => {
        server.listen(0, "127.0.0.1", () => resolve());
    });
    const address = server.address();
    if (!address || typeof address === "string") {
        throw new Error("test webhook server did not bind a port");
    }
    baseUrl = `http://127.0.0.1:${address.port}`;
});

after(async () => {
    await new Promise<void>((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
    });
});

function webhookSettings(path: string): WebhookSettings {
    const settings = new WebhookSettings();
    settings.enabled = true;
    settings.url = `${baseUrl}${path}`;
    settings.method = "POST";
    return settings;
}

function assertFaithfulJson(body: string, expected: WebhookMail): void {
    let parsed: unknown;
    try {
        parsed = JSON.parse(body);
    } catch (error) {
        assert.fail(
            `webhook body is not JSON (${(error as Error).message}): ${JSON.stringify(body)}`
        );
    }
    assert.deepEqual(parsed, expected);
}

function baseMail(over: Partial<WebhookMail> = {}): WebhookMail {
    return {
        id: "42",
        url: `${FRONTEND_URL}?mail_id=42`,
        from: "Attacker <attacker@example.com>",
        to: RECIPIENT,
        subject: "Monthly invoice",
        raw: "From: Attacker <attacker@example.com>\r\nSubject: Monthly invoice\r\n\r\nHello\r\n",
        parsedText: "Hello\n",
        parsedHtml: "<p>Hello</p>",
        ...over,
    };
}

async function bodiesFor(path: string, action: () => Promise<unknown>): Promise<string[]> {
    const start = recorded.length;
    await action();
    return recorded.slice(start).filter((entry) => entry.url === path).map((entry) => entry.body);
}

function memoryKv(entries: Record<string, unknown>) {
    return {
        async get(key: string, type?: string) {
            if (!Object.prototype.hasOwnProperty.call(entries, key)) {
                return null;
            }
            const value = entries[key];
            if (type === "json") {
                return value;
            }
            return typeof value === "string" ? value : JSON.stringify(value);
        },
    };
}

function memoryDb() {
    return {
        prepare(sql: string) {
            const statement = {
                bind(..._args: unknown[]) {
                    return statement;
                },
                async first() {
                    if (sql.includes("FROM raw_mails")) {
                        return "42";
                    }
                    return null;
                },
                async run() {
                    return { success: true };
                },
                async all() {
                    return { results: [] };
                },
            };
            return statement;
        },
    };
}

function inboundMessage(raw: string) {
    return {
        from: "attacker@example.com",
        to: RECIPIENT,
        headers: new Headers([["Message-ID", MESSAGE_ID]]),
        raw: new Blob([raw]).stream(),
        rawSize: raw.length,
        setReject(reason: string) {
            throw new Error(`message rejected: ${reason}`);
        },
        async forward() {
            throw new Error("forward was not configured");
        },
        async reply() {
            throw new Error("auto reply was not configured");
        },
    };
}

function rawMessage(): string {
    return [
        "From: Attacker <attacker@example.com>",
        `To: ${RECIPIENT}`,
        "Subject: Invoice $'",
        "Date: Sun, 06 Dec 2026 00:00:00 +0000",
        "MIME-Version: 1.0",
        "Content-Type: multipart/alternative; boundary=bnd",
        "",
        "--bnd",
        "Content-Type: text/plain; charset=utf-8",
        "Content-Transfer-Encoding: 8bit",
        "",
        "Please pay $' now",
        "--bnd",
        "Content-Type: text/html; charset=utf-8",
        "Content-Transfer-Encoding: 8bit",
        "",
        "<p>Please pay $' now</p>",
        "--bnd--",
        "",
    ].join("\r\n");
}

function deliveryEnv(entries: Record<string, unknown>) {
    return {
        KV: memoryKv(entries),
        DB: memoryDb(),
        ENABLE_WEBHOOK: true,
        FRONTEND_URL,
    };
}

async function expectedFromRaw(raw: string): Promise<WebhookMail> {
    const parsed = await commonParseMail({ rawEmail: raw });
    assert.ok(parsed, "parser returned no message");
    assert.ok(parsed.subject.includes("$'"), "parser dropped $' from the subject");
    assert.ok(parsed.text.includes("$'"), "parser dropped $' from the text body");
    assert.ok(parsed.html.includes("$'"), "parser dropped $' from the html body");
    assert.ok(raw.includes("$'"), "raw message does not contain $'");
    return {
        id: "42",
        url: `${FRONTEND_URL}?mail_id=42`,
        from: parsed.sender,
        to: RECIPIENT,
        subject: parsed.subject,
        raw,
        parsedText: parsed.text,
        parsedHtml: parsed.html,
    };
}

test("benign inbound mail is posted as the default webhook JSON", async () => {
    const path = "/benign";
    const raw = [
        "From: Attacker <attacker@example.com>",
        `To: ${RECIPIENT}`,
        "Subject: Monthly invoice",
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
        "",
        "Hello",
        "",
    ].join("\r\n");
    const settings = webhookSettings(path);
    const env = deliveryEnv({
        [CONSTANTS.WEBHOOK_KV_ADMIN_MAIL_SETTINGS_KEY]: settings,
    });
    const bodies = await bodiesFor(path, async () => {
        await email(inboundMessage(raw) as never, env as never, {} as never);
    });
    assert.equal(bodies.length, 1);
    const parsed = await commonParseMail({ rawEmail: raw });
    assertFaithfulJson(bodies[0], {
        id: "42",
        url: `${FRONTEND_URL}?mail_id=42`,
        from: parsed?.sender || "",
        to: RECIPIENT,
        subject: parsed?.subject || "",
        raw,
        parsedText: parsed?.text || "",
        parsedHtml: parsed?.html || "",
    });
});

test("admin mail webhook keeps dollar patterns from an inbound message", async () => {
    const path = "/admin-mail";
    const raw = rawMessage();
    const settings = webhookSettings(path);
    const env = deliveryEnv({
        [CONSTANTS.WEBHOOK_KV_ADMIN_MAIL_SETTINGS_KEY]: settings,
    });
    const bodies = await bodiesFor(path, async () => {
        await email(inboundMessage(raw) as never, env as never, {} as never);
    });
    assert.equal(bodies.length, 1);
    assertFaithfulJson(bodies[0], await expectedFromRaw(raw));
});

test("mailbox webhook keeps dollar patterns from an inbound message", async () => {
    const path = "/mailbox-mail";
    const raw = rawMessage();
    const settings = webhookSettings(path);
    const env = deliveryEnv({
        [CONSTANTS.WEBHOOK_KV_SETTINGS_KEY]: {
            enableAllowList: true,
            allowList: [RECIPIENT],
        },
        [`${CONSTANTS.WEBHOOK_KV_USER_SETTINGS_KEY}:${RECIPIENT}`]: settings,
    });
    const bodies = await bodiesFor(path, async () => {
        await email(inboundMessage(raw) as never, env as never, {} as never);
    });
    assert.equal(bodies.length, 1);
    assertFaithfulJson(bodies[0], await expectedFromRaw(raw));
});

test("triggerWebhook posts the same fields the mail handler parsed", async () => {
    const path = "/trigger";
    const raw = rawMessage();
    const settings = webhookSettings(path);
    const env = deliveryEnv({
        [CONSTANTS.WEBHOOK_KV_ADMIN_MAIL_SETTINGS_KEY]: settings,
        [`${CONSTANTS.WEBHOOK_KV_USER_SETTINGS_KEY}:${RECIPIENT}`]: webhookSettings(path),
    });
    const bodies = await bodiesFor(path, async () => {
        await triggerWebhook(
            { env } as never,
            RECIPIENT,
            { rawEmail: raw },
            MESSAGE_ID,
        );
    });
    assert.equal(bodies.length, 2);
    const expected = await expectedFromRaw(raw);
    for (const body of bodies) {
        assertFaithfulJson(body, expected);
    }
});

for (const field of ["from", "subject", "raw", "parsedText", "parsedHtml"] as const) {
    for (const pattern of PATTERNS) {
        test(`sendWebhook preserves ${JSON.stringify(pattern)} in ${field}`, async () => {
            const path = `/field/${field}/${encodeURIComponent(pattern)}`;
            const expected = baseMail({ [field]: pattern });
            const settings = webhookSettings(path);
            const bodies = await bodiesFor(path, async () => {
                const result = await sendWebhook(settings, expected);
                assert.equal(result.success, true);
            });
            assert.equal(bodies.length, 1);
            assertFaithfulJson(bodies[0], expected);
        });
    }
}
