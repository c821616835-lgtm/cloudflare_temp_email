/**
 * Spec for the junk-filter sender-check bypass.
 *
 * These tests exercise the email() handler at worker/src/email/index.ts.
 * They fail while a sender-supplied Authentication-Results or Received-SPF
 * header can satisfy SPF, DKIM, or DMARC. They pass once the filter trusts
 * only the Authentication-Results field prepended by the receiving platform
 * (the first one, authserv-id mx.cloudflare.net) and treats a check as failed
 * when any result in that field is not pass.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { commonParseMail } from "../src/common.ts";
import { check_if_junk_mail } from "../src/email/check_junk.ts";
import { email } from "../src/email/index.ts";

const ENVELOPE_FROM = "phish@attacker.example";
const ENVELOPE_TO = "victim@box.example";
const MESSAGE_ID = "<m1@attacker.example>";

const PLATFORM_FAIL =
    "Authentication-Results: mx.cloudflare.net; spf=fail; dkim=fail; dmarc=fail";
const PLATFORM_PASS =
    "Authentication-Results: mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass";
const SENDER_AUTH_PASS =
    "Authentication-Results: attacker.example; spf=pass; dkim=pass; dmarc=pass";
const SENDER_AUTH_PASS_COPIED_ID =
    "Authentication-Results: mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass";
const SENDER_AUTH_FAIL =
    "Authentication-Results: attacker.example; spf=fail; dkim=fail; dmarc=fail";
const SENDER_SPF_PASS = "Received-SPF: Pass";
const SENDER_SPF_FAIL = "Received-SPF: fail";

type StoredMail = {
    source: string;
    address: string;
    raw: string;
    messageId: string | null;
};

type Delivery = {
    rejects: string[];
    forwards: string[];
    inserts: StoredMail[];
};

function rawMessage(headers: string[]): string {
    return [
        ...headers,
        "From: Blocked Sender <phish@attacker.example>",
        "To: Victim <victim@box.example>",
        "Subject: Invoice",
        `Message-ID: ${MESSAGE_ID}`,
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
        "",
        "Please pay this invoice.",
    ].join("\r\n");
}

function checkListEnv(checks: string[] = ["spf", "dkim", "dmarc"]): Record<string, string> {
    return {
        ENABLE_CHECK_JUNK_MAIL: "true",
        JUNK_MAIL_CHECK_LIST: JSON.stringify(checks),
        JUNK_MAIL_FORCE_PASS_LIST: "[]",
    };
}

function forcePassEnv(checks: string[] = ["spf", "dkim", "dmarc"]): Record<string, string> {
    return {
        ENABLE_CHECK_JUNK_MAIL: "true",
        JUNK_MAIL_CHECK_LIST: "[]",
        JUNK_MAIL_FORCE_PASS_LIST: JSON.stringify(checks),
    };
}

async function deliver(raw: string, env: Record<string, string>): Promise<Delivery> {
    const rejects: string[] = [];
    const forwards: string[] = [];
    const inserts: StoredMail[] = [];
    const db = {
        prepare(sql: string) {
            return {
                bind(...args: unknown[]) {
                    return {
                        async first() {
                            if (sql.includes("FROM address")) {
                                return 1;
                            }
                            return null;
                        },
                        async run() {
                            if (sql.includes("INSERT INTO raw_mails")) {
                                inserts.push({
                                    source: String(args[0]),
                                    address: String(args[1]),
                                    raw: String(args[2]),
                                    messageId: (args[3] as string | null) ?? null,
                                });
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
    const bytes = new TextEncoder().encode(raw);
    const message = {
        from: ENVELOPE_FROM,
        to: ENVELOPE_TO,
        headers: new Headers({ "Message-ID": MESSAGE_ID }),
        raw: new ReadableStream<Uint8Array>({
            start(controller) {
                controller.enqueue(bytes);
                controller.close();
            },
        }),
        rawSize: bytes.byteLength,
        setReject(reason: string) {
            rejects.push(reason);
        },
        async forward(rcpt: string) {
            forwards.push(rcpt);
        },
        async reply() {
            throw new Error("reply was called");
        },
    };

    await email(message as never, { DB: db, ...env } as never, {} as never);
    return { rejects, forwards, inserts };
}

function assertRejected(delivery: Delivery, label = "") {
    const stored = delivery.inserts[0];
    assert.equal(
        delivery.inserts.length,
        0,
        `${label} wrote raw_mails source=${stored?.source ?? ""} address=${stored?.address ?? ""}`,
    );
    assert.deepEqual(delivery.rejects, ["Junk mail"], label);
    assert.deepEqual(delivery.forwards, [], label);
}

function assertStored(delivery: Delivery) {
    assert.deepEqual(delivery.rejects, []);
    assert.equal(delivery.inserts.length, 1);
    assert.equal(delivery.inserts[0].source, ENVELOPE_FROM);
    assert.equal(delivery.inserts[0].address, ENVELOPE_TO);
    assert.match(delivery.inserts[0].raw, /^From: Blocked Sender <phish@attacker\.example>/m);
    assert.deepEqual(delivery.forwards, []);
}

async function expectJunk(raw: string, env: Record<string, string>, label = "") {
    assertRejected(await deliver(raw, env), label);
    assert.equal(
        await check_if_junk_mail(env as never, ENVELOPE_TO, { rawEmail: raw }, MESSAGE_ID),
        true,
        label,
    );
}

async function expectInbox(raw: string, env: Record<string, string>) {
    const delivery = await deliver(raw, env);
    assertStored(delivery);
    assert.equal(
        await check_if_junk_mail(env as never, ENVELOPE_TO, { rawEmail: raw }, MESSAGE_ID),
        false,
    );
    return delivery;
}

describe("postal-mime keeps every authentication header for the junk filter", () => {
    it("preserves platform and sender Authentication-Results in arrival order", async () => {
        const raw = rawMessage([
            PLATFORM_FAIL,
            SENDER_SPF_FAIL,
            SENDER_AUTH_PASS,
            SENDER_SPF_PASS,
        ]);
        const parsed = await commonParseMail({ rawEmail: raw });
        const names = (parsed?.headers ?? []).map((header) => header.key.toLowerCase());
        const authResults = (parsed?.headers ?? []).filter(
            (header) => header.key.toLowerCase() === "authentication-results",
        );
        const receivedSpf = (parsed?.headers ?? []).filter(
            (header) => header.key.toLowerCase() === "received-spf",
        );

        assert.ok(names.includes("authentication-results"));
        assert.equal(authResults.length, 2);
        assert.match(authResults[0].value, /^mx\.cloudflare\.net;/);
        assert.match(authResults[0].value, /dkim=fail/);
        assert.match(authResults[0].value, /dmarc=fail/);
        assert.match(authResults[0].value, /spf=fail/);
        assert.match(authResults[1].value, /dkim=pass/);
        assert.match(authResults[1].value, /dmarc=pass/);
        assert.equal(receivedSpf.length, 2);
        assert.match(receivedSpf[0].value, /fail/);
        assert.match(receivedSpf[1].value, /pass/i);
    });
});

describe("junk filter trusts only the platform Authentication-Results", () => {
    it("check list: a later passing Authentication-Results does not clear a platform failure", async () => {
        const raw = rawMessage([
            PLATFORM_FAIL,
            SENDER_SPF_FAIL,
            SENDER_AUTH_PASS,
            SENDER_SPF_PASS,
        ]);
        await expectJunk(raw, checkListEnv());
    });

    it("force pass list: a later passing Authentication-Results does not clear a platform failure", async () => {
        const raw = rawMessage([
            PLATFORM_FAIL,
            SENDER_SPF_FAIL,
            SENDER_AUTH_PASS,
            SENDER_SPF_PASS,
        ]);
        await expectJunk(raw, forcePassEnv());
    });

    it("a later Authentication-Results that copies the platform authserv-id is ignored", async () => {
        const raw = rawMessage([PLATFORM_FAIL, SENDER_AUTH_PASS_COPIED_ID]);
        await expectJunk(raw, checkListEnv());
        await expectJunk(raw, forcePassEnv());
    });

    it("check list: each required method stays failed when only that method was forged", async () => {
        const cases = [
            {
                checks: ["dkim"],
                headers: [
                    "Authentication-Results: mx.cloudflare.net; spf=pass; dkim=fail; dmarc=pass",
                    "Authentication-Results: attacker.example; dkim=pass",
                ],
            },
            {
                checks: ["dmarc"],
                headers: [
                    "Authentication-Results: mx.cloudflare.net; spf=pass; dkim=pass; dmarc=fail",
                    "Authentication-Results: attacker.example; dmarc=pass",
                ],
            },
            {
                checks: ["spf"],
                headers: [
                    "Authentication-Results: mx.cloudflare.net; spf=fail; dkim=pass; dmarc=pass",
                    SENDER_SPF_PASS,
                    "Authentication-Results: attacker.example; spf=pass",
                ],
            },
        ];
        for (const item of cases) {
            const raw = rawMessage(item.headers);
            await expectJunk(raw, checkListEnv(item.checks), item.checks.join(","));
        }
    });

    it("force pass list: each required method stays failed when only that method was forged", async () => {
        const cases = [
            {
                checks: ["dkim"],
                headers: [
                    "Authentication-Results: mx.cloudflare.net; spf=pass; dkim=fail; dmarc=pass",
                    "Authentication-Results: attacker.example; dkim=pass",
                ],
            },
            {
                checks: ["dmarc"],
                headers: [
                    "Authentication-Results: mx.cloudflare.net; spf=pass; dkim=pass; dmarc=fail",
                    "Authentication-Results: attacker.example; dmarc=pass",
                ],
            },
            {
                checks: ["spf"],
                headers: [
                    "Authentication-Results: mx.cloudflare.net; spf=fail; dkim=pass; dmarc=pass",
                    SENDER_SPF_PASS,
                ],
            },
        ];
        for (const item of cases) {
            const raw = rawMessage(item.headers);
            await expectJunk(raw, forcePassEnv(item.checks), item.checks.join(","));
        }
    });

    it("force pass list: sender headers alone do not satisfy a required check", async () => {
        const raw = rawMessage([SENDER_AUTH_PASS, SENDER_SPF_PASS]);
        await expectJunk(raw, forcePassEnv());
    });

    it("check list: a platform SPF failure counts even without a Received-SPF header", async () => {
        const raw = rawMessage([
            "Authentication-Results: mx.cloudflare.net; spf=fail; dkim=pass; dmarc=pass",
        ]);
        await expectJunk(raw, checkListEnv(["spf"]));
    });

    it("a pass and a fail for the same method in the platform field is a failure", async () => {
        const raw = rawMessage([
            "Authentication-Results: mx.cloudflare.net; spf=pass; dkim=pass header.d=good.example; dkim=fail header.d=evil.example; dmarc=pass",
        ]);
        await expectJunk(raw, checkListEnv(["dkim"]));
        await expectJunk(raw, forcePassEnv(["dkim"]));
    });

    it("softfail in the platform field is not a pass", async () => {
        const raw = rawMessage([
            "Authentication-Results: mx.cloudflare.net; spf=softfail; dkim=pass; dmarc=pass",
        ]);
        await expectJunk(raw, checkListEnv(["spf"]));
        await expectJunk(raw, forcePassEnv(["spf"]));
    });

    it("both lists together still reject when a sender header says pass", async () => {
        const raw = rawMessage([
            PLATFORM_FAIL,
            SENDER_AUTH_PASS,
            SENDER_SPF_PASS,
        ]);
        await expectJunk(raw, {
            ENABLE_CHECK_JUNK_MAIL: "true",
            JUNK_MAIL_CHECK_LIST: '["spf","dkim","dmarc"]',
            JUNK_MAIL_FORCE_PASS_LIST: '["spf","dkim","dmarc"]',
        });
    });
});

describe("honest platform results are not overridden by sender headers", () => {
    it("check list stores mail when the platform field is entirely pass", async () => {
        const raw = rawMessage([PLATFORM_PASS]);
        const delivery = await expectInbox(raw, checkListEnv());
        assert.match(delivery.inserts[0].raw, /Authentication-Results: mx\.cloudflare\.net; spf=pass/);
    });

    it("force pass list stores mail when the platform field is entirely pass and no Received-SPF is present", async () => {
        const raw = rawMessage([PLATFORM_PASS]);
        const delivery = await expectInbox(raw, forcePassEnv());
        assert.match(delivery.inserts[0].raw, /Authentication-Results: mx\.cloudflare\.net; spf=pass/);
    });

    it("ignores a sender failure when the platform field passed", async () => {
        const raw = rawMessage([
            PLATFORM_PASS,
            SENDER_AUTH_FAIL,
            SENDER_SPF_FAIL,
        ]);
        await expectInbox(raw, checkListEnv());
        await expectInbox(raw, forcePassEnv());
    });

    it("rejects mail when the platform field failed and the sender added nothing", async () => {
        const raw = rawMessage([PLATFORM_FAIL, SENDER_SPF_FAIL]);
        await expectJunk(raw, checkListEnv());
        await expectJunk(raw, forcePassEnv());
    });

    it("does not filter when the junk check is disabled", async () => {
        const raw = rawMessage([
            PLATFORM_FAIL,
            SENDER_AUTH_PASS,
            SENDER_SPF_PASS,
        ]);
        await expectInbox(raw, {
            ENABLE_CHECK_JUNK_MAIL: "false",
            JUNK_MAIL_CHECK_LIST: '["spf","dkim","dmarc"]',
            JUNK_MAIL_FORCE_PASS_LIST: '["spf","dkim","dmarc"]',
        });
    });
});
