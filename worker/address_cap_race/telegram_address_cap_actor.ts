/**
 * Worker-thread entry for the address-cap tests.
 * Each thread loads this module separately, so a process-local lock in the
 * product code cannot serialize callers that share only KV and D1.
 */
import { parentPort, workerData } from "node:worker_threads";

import { Jwt } from "hono/utils/jwt";

import { bindTelegramAddress, tgUserNewAddress } from "../src/telegram_api/common";
import miniapp from "../src/telegram_api/miniapp";

type RpcPending = {
    resolve: (value: unknown) => void;
    reject: (error: Error) => void;
};

type Statement = {
    sql: string;
    params: unknown[];
    bind: (...params: unknown[]) => Statement;
    run: () => Promise<unknown>;
    first: (col?: string) => Promise<unknown>;
    all: () => Promise<unknown>;
};

const pending = new Map<number, RpcPending>();
let nextReqId = 0;

function rpc(op: string, payload: Record<string, unknown>): Promise<unknown> {
    const reqId = ++nextReqId;
    return new Promise((resolve, reject) => {
        pending.set(reqId, { resolve, reject });
        parentPort!.postMessage({
            type: "rpc",
            reqId,
            actorId: workerData.id,
            op,
            payload,
        });
    });
}

function decodeKv(raw: unknown, type: unknown): unknown {
    if (raw == null) {
        return null;
    }
    const kind = typeof type === "string" ? type : (type as { type?: string } | undefined)?.type;
    if (kind === "json") {
        return JSON.parse(String(raw));
    }
    return raw;
}

function makeKv() {
    return {
        async get(key: string, type?: unknown) {
            const raw = await rpc("kv.get", { key, type: type ?? null });
            return decodeKv(raw, type);
        },
        async put(key: string, value: string) {
            await rpc("kv.put", { key, value });
        },
        async delete(key: string) {
            await rpc("kv.delete", { key });
        },
    };
}

function makeStatement(sql: string, params: unknown[] = []): Statement {
    const statement: Statement = {
        sql,
        params,
        bind(...next: unknown[]) {
            return makeStatement(sql, next);
        },
        run() {
            return rpc("db.run", { sql: statement.sql, params: statement.params });
        },
        first(col?: string) {
            return rpc("db.first", { sql: statement.sql, params: statement.params, col: col ?? null });
        },
        all() {
            return rpc("db.all", { sql: statement.sql, params: statement.params });
        },
    };
    return statement;
}

function makeDb() {
    return {
        prepare(sql: string) {
            return makeStatement(sql);
        },
        batch(statements: Statement[]) {
            return rpc("db.batch", {
                statements: statements.map((statement) => ({
                    sql: statement.sql,
                    params: statement.params,
                })),
            });
        },
        exec(sql: string) {
            return rpc("db.exec", { sql });
        },
    };
}

function makeContext(env: Record<string, unknown>, body: Record<string, unknown>) {
    const headerGet = () => null;
    return {
        env: {
            ...env,
            KV: makeKv(),
            DB: makeDb(),
        },
        req: {
            json: async () => body,
            raw: {
                headers: { get: headerGet },
                url: "https://cap.test/telegram/new_address",
            },
            url: "https://cap.test/telegram/new_address",
            header: headerGet,
            path: "/telegram/new_address",
        },
        get(_key: string) {
            return undefined;
        },
        set() {
            return undefined;
        },
        json(data: unknown, status = 200) {
            return { kind: "json" as const, status, data };
        },
        text(message: string, status = 200) {
            return { kind: "text" as const, status, message };
        },
        header() {
            return undefined;
        },
    };
}

async function signJwt(env: Record<string, unknown>, address: string, addressId: number) {
    return Jwt.sign(
        { address, address_id: addressId },
        env.JWT_SECRET as string,
        "HS256",
    );
}

async function run(message: {
    op: string;
    userId?: string;
    address?: string;
    jwt?: string;
    initData?: string;
    env: Record<string, unknown>;
    addressId?: number;
}) {
    const context = makeContext(message.env, {
        initData: message.initData,
        address: message.address,
        jwt: message.jwt,
        cf_token: "unused-when-turnstile-is-not-configured",
    });

    if (message.op === "sign") {
        const jwt = await signJwt(message.env, message.address!, message.addressId!);
        return { ok: true, jwt };
    }

    try {
        if (message.op === "new-fn") {
            const created = await tgUserNewAddress(context as never, message.userId!, message.address ?? "");
            return { ok: true, address: created.address, jwt: created.jwt };
        }
        if (message.op === "bind-fn") {
            const address = await bindTelegramAddress(context as never, message.userId!, message.jwt!);
            return { ok: true, address };
        }
        if (message.op === "new-http") {
            const response = await miniapp.newTelegramAddress(context as never);
            if (response.kind === "json" && response.status === 200) {
                const data = response.data as { address: string; jwt: string };
                return { ok: true, status: response.status, address: data.address, jwt: data.jwt };
            }
            return { ok: false, status: response.status, error: response.kind === "text" ? response.message : "rejected" };
        }
        if (message.op === "bind-http") {
            const response = await miniapp.bindAddress(context as never);
            if (response.kind === "json" && response.status === 200) {
                return { ok: true, status: response.status };
            }
            return { ok: false, status: response.status, error: response.kind === "text" ? response.message : "rejected" };
        }
        throw new Error(`unknown op ${message.op}`);
    } catch (error) {
        return { ok: false, error: (error as Error).message };
    }
}

parentPort!.on("message", (message) => {
    if (message.type !== "run") {
        if (message.type === "rpc-result") {
            const waiter = pending.get(message.reqId);
            pending.delete(message.reqId);
            if (!waiter) {
                return;
            }
            if (message.error) {
                waiter.reject(new Error(message.error));
            } else {
                waiter.resolve(message.result);
            }
        }
        return;
    }
    run(message).then(
        (result) => parentPort!.postMessage({ type: "done", runId: message.runId, result }),
        (error) => parentPort!.postMessage({
            type: "done",
            runId: message.runId,
            error: (error as Error).stack || (error as Error).message,
        }),
    );
});

parentPort!.postMessage({ type: "ready" });
