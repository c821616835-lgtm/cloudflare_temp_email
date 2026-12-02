import worker from "../src/worker";

/**
 * Test harness around the real worker.
 *
 * Mailbox handlers authorize an address id, then read or write mailbox data
 * by the address name stored in the credential. This wrapper can replace the
 * address row after that lookup and before the name-keyed statement, using
 * the worker's own transfer route and inbound email handler. The data
 * statement still runs on the real D1 binding.
 */

type RaceArm = {
    fired: boolean;
    triggerSql: string;
    transferStatus: number;
    transferBody: string;
    address: string;
    marker: string;
    userToken: string;
    addressId: number | string;
    targetEmail: string;
};

const SENTINEL_UPDATED_AT = "2000-01-01 00:00:00";

let rawEnv: Bindings | null = null;
let rawCtx: ExecutionContext | null = null;
let race: RaceArm | null = null;
let outboundSends = 0;

function isNameKeyedMailboxUse(sql: string): boolean {
    const normalized = sql.trim().toLowerCase().replace(/\s+/g, " ");
    if (
        normalized.includes("raw_mails")
        || normalized.includes("sendbox")
        || normalized.includes("address_sender")
        || normalized.includes("auto_reply_mails")
    ) {
        return true;
    }
    const updatesAddress = normalized.startsWith("update address ")
        || normalized.startsWith("delete from address ");
    return updatesAddress;
}

function makeInboundMessage(address: string, marker: string): ForwardableEmailMessage {
    const raw = [
        "From: notifier@example.test",
        `To: ${address}`,
        "Subject: verification",
        "Message-ID: <post-transfer@example.test>",
        "",
        marker,
    ].join("\r\n");
    const headers = new Headers();
    headers.set("Message-ID", "<post-transfer@example.test>");
    const stream = new ReadableStream({
        start(controller) {
            controller.enqueue(new TextEncoder().encode(raw));
            controller.close();
        },
    });
    return {
        from: "notifier@example.test",
        to: address,
        raw: stream,
        headers,
        rawSize: raw.length,
        setReject() { },
        async forward() { },
        async reply() { },
    } as unknown as ForwardableEmailMessage;
}

async function replaceAddressBeforeUse(sql: string): Promise<void> {
    if (!race || race.fired || !rawEnv || !rawCtx || !isNameKeyedMailboxUse(sql)) {
        return;
    }
    race.fired = true;
    race.triggerSql = sql;
    const transferRequest = new Request("http://transfer-token-tests.local/user_api/transfer_address", {
        method: "POST",
        headers: {
            "content-type": "application/json",
            "x-user-token": race.userToken,
        },
        body: JSON.stringify({
            address_id: race.addressId,
            target_user_email: race.targetEmail,
        }),
    });
    const transferResponse = await worker.fetch(transferRequest, rawEnv, rawCtx);
    race.transferStatus = transferResponse.status;
    race.transferBody = await transferResponse.text();
    if (!transferResponse.ok) {
        return;
    }
    await rawEnv.DB.prepare(
        `UPDATE address SET updated_at = ? WHERE name = ?`
    ).bind(SENTINEL_UPDATED_AT, race.address).run();
    await worker.email(makeInboundMessage(race.address, race.marker), rawEnv, rawCtx);
}

function wrapStatement(statement: D1PreparedStatement, sql: string) {
    let current = statement;
    return {
        bind(...values: unknown[]) {
            current = statement.bind(...values);
            return this;
        },
        async first<T = unknown>(column?: string) {
            await replaceAddressBeforeUse(sql);
            return column === undefined ? current.first<T>() : current.first<T>(column);
        },
        async all<T = unknown>() {
            await replaceAddressBeforeUse(sql);
            return current.all<T>();
        },
        async run<T = unknown>() {
            await replaceAddressBeforeUse(sql);
            return current.run<T>();
        },
        async raw<T = unknown>(options?: { columnNames?: boolean }) {
            await replaceAddressBeforeUse(sql);
            return current.raw<T>(options);
        },
    };
}

function wrapDatabase(database: D1Database): D1Database {
    return {
        prepare(sql: string) {
            return wrapStatement(database.prepare(sql), sql) as unknown as D1PreparedStatement;
        },
        async dump() {
            return database.dump();
        },
        async batch<T = unknown>(statements: D1PreparedStatement[]) {
            return database.batch<T>(statements);
        },
        async exec(sql: string) {
            return database.exec(sql);
        },
    };
}

function mailboxEnv(env: Bindings): Bindings {
    return {
        ...env,
        DB: wrapDatabase(env.DB),
        SEND_MAIL: {
            async send() {
                outboundSends += 1;
            },
        },
    } as Bindings;
}

async function handleTest(request: Request, env: Bindings): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/__test/exec" && request.method === "POST") {
        const { statements } = await request.json() as { statements: string[] };
        for (const statement of statements) {
            try {
                await env.DB.prepare(statement).run();
            } catch (error) {
                const message = error instanceof Error ? error.message : String(error);
                return new Response(`${message}\nSTATEMENT:${statement.slice(0, 300)}`, { status: 500 });
            }
        }
        return new Response("ok");
    }
    if (url.pathname === "/__test/query" && request.method === "POST") {
        const { sql, params } = await request.json() as { sql: string; params?: unknown[] };
        const statement = env.DB.prepare(sql);
        const bound = params && params.length > 0 ? statement.bind(...params) : statement;
        if (sql.trim().toLowerCase().startsWith("select")) {
            const { results } = await bound.all();
            return Response.json({ results });
        }
        const result = await bound.run();
        return Response.json({ success: result.success, changes: result.meta?.changes ?? null });
    }
    if (url.pathname === "/__test/email" && request.method === "POST") {
        const { address, marker } = await request.json() as { address: string; marker: string };
        await worker.email(makeInboundMessage(address, marker), env, rawCtx as ExecutionContext);
        return Response.json({ ok: true });
    }
    if (url.pathname === "/__test/arm" && request.method === "POST") {
        const body = await request.json() as Omit<RaceArm, "fired" | "triggerSql" | "transferStatus" | "transferBody">;
        race = {
            ...body,
            fired: false,
            triggerSql: "",
            transferStatus: 0,
            transferBody: "",
        };
        return Response.json({ armed: true });
    }
    if (url.pathname === "/__test/disarm" && request.method === "POST") {
        const snapshot = race;
        race = null;
        return Response.json({
            fired: snapshot?.fired ?? false,
            triggerSql: snapshot?.triggerSql ?? "",
            transferStatus: snapshot?.transferStatus ?? 0,
            transferBody: snapshot?.transferBody ?? "",
        });
    }
    if (url.pathname === "/__test/kv-get") {
        const key = url.searchParams.get("key") || "";
        return Response.json({ value: await env.KV.get(key) });
    }
    if (url.pathname === "/__test/kv-put" && request.method === "POST") {
        const { key, value } = await request.json() as { key: string; value: string };
        await env.KV.put(key, value);
        return Response.json({ ok: true });
    }
    if (url.pathname === "/__test/send-count") {
        return Response.json({ sends: outboundSends });
    }
    if (url.pathname === "/__test/reset-send-count" && request.method === "POST") {
        outboundSends = 0;
        return Response.json({ sends: outboundSends });
    }
    return new Response("Not Found", { status: 404 });
}

export default {
    async fetch(request: Request, env: Bindings, ctx: ExecutionContext): Promise<Response> {
        rawEnv = env;
        rawCtx = ctx;
        const url = new URL(request.url);
        if (url.pathname.startsWith("/__test/")) {
            return handleTest(request, env);
        }
        return worker.fetch(request, mailboxEnv(env), ctx);
    },
};
