// Spec for the outbound SMTP injection fix.
// These assertions describe the safe behavior. They fail while recipient
// addresses, display names, and subjects are copied into the SMTP conversation
// without a CR/LF check.
//
// Run from worker/:
//   node --import ./smtp_injection_tests/register_hooks.mjs --test --test-reporter=spec smtp_injection_tests/smtp_command_injection.test.ts

import assert from "node:assert/strict";
import { after, before, describe, test } from "node:test";
import { Jwt } from "hono/utils/jwt";

import { CONSTANTS } from "../src/constants";
import { sendMail } from "../src/mails_api/send_mail_api";
import worker from "../src/worker";
import { startSmtpServer } from "./smtp_test_server.mjs";

const JWT_SECRET = "test-jwt-secret";
const ADMIN_AUTH = "test-admin-auth";
const DOMAIN = "example.test";
const SENDER = `sender@${DOMAIN}`;
const FRIEND = "friend@example.com";
const VICTIM = "victim@example.com";
// worker-mailer writes `RCPT TO: <${email}>`. The ">" before the break closes
// the first path; the client appends the closing ">" of the injected command.
const injectedRecipient = (lineBreak: string) =>
    `${FRIEND}>${lineBreak}RCPT TO:<${VICTIM}`;

const state = {
    balance: 1,
    settings: new Map<string, string>(),
    sendbox: [] as unknown[],
    kv: new Map<string, string>(),
};

function createDb() {
    return {
        prepare(sql: string) {
            return {
                bind(...params: unknown[]) {
                    const statement = {
                        async first(column?: string) {
                            if (sql.includes("address_sender") && sql.includes("balance")) {
                                if (!state.balance || state.balance <= 0) {
                                    return null;
                                }
                                return column === "balance" || column === undefined
                                    ? state.balance
                                    : state.balance;
                            }
                            if (sql.includes("FROM settings")) {
                                const value = state.settings.get(String(params[0]));
                                if (value == null) {
                                    return null;
                                }
                                return column === "value" || column === undefined ? value : value;
                            }
                            return null;
                        },
                        async run() {
                            if (sql.includes("UPDATE address_sender SET balance = balance - 1")) {
                                state.balance -= 1;
                                return { success: true };
                            }
                            if (sql.includes("INSERT INTO sendbox")) {
                                state.sendbox.push(params);
                                return { success: true };
                            }
                            return { success: true };
                        },
                        async all() {
                            return { results: [] };
                        },
                    };
                    return statement;
                },
            };
        },
    };
}

function createEnv(port: number) {
    return {
        DB: createDb(),
        JWT_SECRET,
        DOMAINS: [DOMAIN],
        ADMIN_PASSWORDS: [ADMIN_AUTH],
        SMTP_CONFIG: {
            [DOMAIN]: {
                host: "127.0.0.1",
                port,
                secure: false,
                startTls: false,
                logLevel: 4,
                socketTimeoutMs: 3000,
            },
        },
        KV: {
            async get(key: string) {
                return state.kv.get(key) ?? null;
            },
            async put(key: string, value: string) {
                state.kv.set(key, value);
            },
        },
    };
}

function createContext(env: ReturnType<typeof createEnv>) {
    return {
        env,
        get(key: string) {
            return undefined;
        },
        req: {
            raw: {
                headers: new Headers(),
                cf: undefined,
            },
        },
    };
}

type MailFields = {
    from_name?: string;
    to_name?: string;
    to_mail?: string;
    subject?: string;
    content?: string;
    is_html?: boolean;
};

function mailBody(overrides: MailFields = {}) {
    return {
        from_name: "Alice",
        to_name: "Bob",
        to_mail: FRIEND,
        subject: "Hello",
        content: "A short note",
        is_html: false,
        ...overrides,
    };
}

async function postJson(
    env: ReturnType<typeof createEnv>,
    path: string,
    body: unknown,
    headers: Record<string, string> = {},
) {
    const response = await worker.fetch(
        new Request(`http://localhost${path}`, {
            method: "POST",
            headers: {
                "content-type": "application/json",
                ...headers,
            },
            body: JSON.stringify(body),
        }),
        env,
        {
            waitUntil() { },
            passThroughOnException() { },
        },
    );
    const text = await response.text();
    return { status: response.status, body: text };
}

describe("outbound SMTP command injection", { concurrency: false, timeout: 15000 }, () => {
    let smtp: Awaited<ReturnType<typeof startSmtpServer>>;
    let env: ReturnType<typeof createEnv>;
    let token = "";

    before(async () => {
        smtp = await startSmtpServer();
        env = createEnv(smtp.port);
        token = await Jwt.sign({ address: SENDER, address_id: 1 }, JWT_SECRET, "HS256");
    });

    after(async () => {
        await smtp.close();
    });

    function resetState() {
        state.balance = 1;
        state.sendbox.length = 0;
        state.kv.clear();
        state.settings.clear();
    }

    function newConnections(start: number) {
        return smtp.connections.slice(start);
    }

    function transcriptOf(start: number) {
        return newConnections(start).map((connection) => connection.lines.join("\n")).join("\n---\n");
    }

    function rcptOf(start: number) {
        return newConnections(start).flatMap((connection) =>
            connection.lines.filter((line) => line.toUpperCase().startsWith("RCPT TO:"))
        );
    }

    async function assertRejectedBeforeSmtp(
        label: string,
        attempt: () => Promise<{ status: number; body: string } | void>,
    ) {
        const connectionStart = smtp.connections.length;
        const balanceBefore = state.balance;
        const sendboxBefore = state.sendbox.length;
        let outcome: { status: number; body: string } | void;
        let thrown: unknown;
        try {
            outcome = await attempt();
        } catch (error) {
            thrown = error;
        }
        const transcript = transcriptOf(connectionStart);
        const queued = newConnections(connectionStart).flatMap((connection) => connection.queued);
        const detail = [
            label,
            `status=${outcome ? outcome.status : "thrown"}`,
            `body=${outcome ? outcome.body : (thrown as Error)?.message}`,
            `balance=${state.balance}`,
            `queued=${JSON.stringify(queued.map((message) => message.rcpts))}`,
            `SMTP:\n${transcript}`,
        ].join("\n");
        if (outcome) {
            assert.notEqual(outcome.status, 200, detail);
        } else {
            assert.ok(thrown instanceof Error, detail);
        }
        assert.equal(state.balance, balanceBefore, detail);
        assert.equal(state.sendbox.length, sendboxBefore, detail);
        assert.equal(smtp.connections.length, connectionStart, detail);
        assert.equal(
            queued.some((message) => message.rcpts.some((recipient) => recipient.toLowerCase().includes(VICTIM))),
            false,
            detail,
        );
    }

    test("a normal message sends one RCPT TO and spends one credit", async () => {
        resetState();
        const connectionStart = smtp.connections.length;
        const outcome = await postJson(env, "/api/send_mail", mailBody(), {
            authorization: `Bearer ${token}`,
        });
        const transcript = transcriptOf(connectionStart);
        assert.equal(outcome.status, 200, `${outcome.body}\n${transcript}`);
        assert.equal(state.balance, 0, transcript);
        assert.deepEqual(rcptOf(connectionStart), [`RCPT TO: <${FRIEND}>`], transcript);
        assert.equal(transcript.includes(`MAIL FROM: <${SENDER}>`), true, transcript);
        const queued = newConnections(connectionStart).flatMap((connection) => connection.queued);
        assert.equal(queued.length, 1, transcript);
        assert.deepEqual(queued[0]?.rcpts, [`<${FRIEND}>`], transcript);
    });

    test("a normal body may contain line breaks and still has one recipient", async () => {
        resetState();
        const connectionStart = smtp.connections.length;
        const outcome = await postJson(env, "/api/send_mail", mailBody({
            content: "line one\r\nline two",
        }), {
            authorization: `Bearer ${token}`,
        });
        const transcript = transcriptOf(connectionStart);
        assert.equal(outcome.status, 200, `${outcome.body}\n${transcript}`);
        assert.deepEqual(rcptOf(connectionStart), [`RCPT TO: <${FRIEND}>`], transcript);
        assert.equal(state.balance, 0);
    });

    test("direct sendMail rejects a recipient that adds another RCPT TO", async () => {
        resetState();
        await assertRejectedBeforeSmtp("direct sendMail to_mail CRLF", async () => {
            await sendMail(createContext(env) as never, SENDER, mailBody({
                to_mail: injectedRecipient("\r\n"),
            }));
            return { status: 200, body: "sendMail resolved" };
        });
    });

    test("POST /api/send_mail rejects CRLF, LF, and CR in the recipient", async () => {
        const payloads = [
            injectedRecipient("\r\n"),
            injectedRecipient("\n"),
            injectedRecipient("\r"),
        ];
        for (const to_mail of payloads) {
            resetState();
            await assertRejectedBeforeSmtp(`POST /api/send_mail to_mail ${JSON.stringify(to_mail)}`, () => {
                return postJson(env, "/api/send_mail", mailBody({ to_mail }), {
                    authorization: `Bearer ${token}`,
                });
            });
        }
    });

    test("POST /api/send_mail rejects CR or LF in from_name, to_name, and subject", async () => {
        const cases: MailFields[] = [
            { from_name: `Alice\r\nCc: ${VICTIM}` },
            { from_name: `Alice\nCc: ${VICTIM}` },
            { to_name: `Bob\r\nBcc: ${VICTIM}` },
            { to_name: `Bob\nBcc: ${VICTIM}` },
            { subject: `Hello\r\nBcc: ${VICTIM}` },
            { subject: `Hello\nBcc: ${VICTIM}` },
            {
                subject: `Hello\r\n.\r\nMAIL FROM:<${SENDER}>\r\nRCPT TO:<${VICTIM}>\r\nDATA\r\n\r\nowned\r\n.`,
            },
        ];
        for (const overrides of cases) {
            resetState();
            await assertRejectedBeforeSmtp(
                `header field ${JSON.stringify(overrides)}`,
                () => postJson(env, "/api/send_mail", mailBody(overrides), {
                    authorization: `Bearer ${token}`,
                }),
            );
        }
    });

    test("POST /external/api/send_mail rejects an injected recipient", async () => {
        resetState();
        await assertRejectedBeforeSmtp("external send_mail", () => {
            return postJson(env, "/external/api/send_mail", {
                token,
                ...mailBody({ to_mail: injectedRecipient("\r\n") }),
            });
        });
    });

    test("POST /admin/send_mail rejects an injected recipient before SMTP", async () => {
        resetState();
        await assertRejectedBeforeSmtp("admin send_mail", () => {
            return postJson(env, "/admin/send_mail", {
                from_mail: SENDER,
                ...mailBody({
                    subject: `Hello\r\n.\r\nRCPT TO:<${VICTIM}>`,
                }),
            }, {
                "x-admin-auth": ADMIN_AUTH,
            });
        });
    });

    test("POST /user_api/verify_code rejects CR or LF in the address passed to sendMail", async () => {
        resetState();
        state.settings.set(CONSTANTS.USER_SETTINGS_KEY, JSON.stringify({
            enable: true,
            enableMailVerify: true,
            verifyMailSender: SENDER,
            enableMailAllowList: false,
        }));
        await assertRejectedBeforeSmtp("verify_code", () => {
            return postJson(env, "/user_api/verify_code", {
                email: injectedRecipient("\r\n"),
            });
        });
        assert.equal(state.kv.size, 0);
    });

    test("message text cannot open a second SMTP transaction to the victim", async () => {
        resetState();
        const filler = "A".repeat(998);
        const content = [
            ".",
            filler,
            `MAIL FROM:<${SENDER}>`,
            `RCPT TO:<${VICTIM}>`,
            "DATA",
            "Subject: smuggled",
            "",
            "owned",
            ".",
        ].join("\r\n");
        const connectionStart = smtp.connections.length;
        const outcome = await postJson(env, "/api/send_mail", mailBody({ content }), {
            authorization: `Bearer ${token}`,
        });
        const transcript = transcriptOf(connectionStart);
        const opened = newConnections(connectionStart);
        const newQueued = opened.flatMap((connection) => connection.queued);
        const accepted = opened.flatMap((connection) => connection.acceptedEver);
        const victimQueued = newQueued.some((message) =>
            message.rcpts.some((recipient) => recipient.toLowerCase().includes(VICTIM))
        );
        assert.equal(victimQueued, false, `${outcome.status} ${outcome.body}\n${transcript}`);
        assert.equal(
            accepted.some((recipient) => recipient.toLowerCase().includes(VICTIM)),
            false,
            transcript,
        );
        if (outcome.status === 200) {
            assert.deepEqual(rcptOf(connectionStart), [`RCPT TO: <${FRIEND}>`], transcript);
            assert.equal(newQueued.length, 1, transcript);
        } else {
            assert.equal(opened.length, 0, transcript);
            assert.equal(state.balance, 1);
        }
    });
});
