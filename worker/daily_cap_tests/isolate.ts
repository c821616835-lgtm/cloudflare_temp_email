/**
 * One worker isolate. Module state here is not shared with other isolates.
 * KV and the DAILY_CAP durable-object namespace are reached through the parent
 * process, which is the shared platform service.
 */
import { parentPort } from "node:worker_threads";
import app from "../src/worker.ts";

type RpcResult = { error?: string; value?: string | null; status?: number; body?: string; result?: unknown };

let rpcId = 1;
const pending = new Map<number, (msg: RpcResult) => void>();

function rpc(op: string, payload: unknown): Promise<RpcResult> {
    const id = rpcId++;
    return new Promise((resolve) => {
        pending.set(id, resolve);
        parentPort!.postMessage({ type: "rpc", id, op, payload });
    });
}

parentPort!.on("message", (msg) => {
    if (msg?.type === "rpc-result") {
        const resolve = pending.get(msg.id);
        if (resolve) {
            pending.delete(msg.id);
            resolve(msg.result as RpcResult);
        }
    } else if (msg?.type === "run") {
        void run(msg).then((out) => {
            parentPort!.postMessage({ type: "done", id: msg.id, out });
        }).catch((error: Error) => {
            parentPort!.postMessage({
                type: "done",
                id: msg.id,
                out: { results: [], addresses: [], users: [], resendCalls: 0, fatal: error?.message || String(error) },
            });
        });
    }
});

function platformKv() {
    return {
        async get(key: string): Promise<string | null> {
            const res = await rpc("kv.get", { key });
            if (res.error) throw new Error(res.error);
            return res.value ?? null;
        },
        async put(key: string, value: string): Promise<void> {
            const res = await rpc("kv.put", { key, value: String(value) });
            if (res.error) throw new Error(res.error);
        },
        async delete(key: string): Promise<void> {
            await rpc("kv.delete", { key });
        },
        async list(): Promise<{ keys: []; list_complete: true; cacheStatus: null }> {
            return { keys: [], list_complete: true, cacheStatus: null };
        },
        async getWithMetadata(key: string): Promise<{ value: string | null; metadata: null; cacheStatus: null }> {
            const value = await this.get(key);
            return { value, metadata: null, cacheStatus: null };
        },
    };
}

function durableObjectNamespace() {
    const idOf = (name: string) => ({
        name,
        toString: () => name,
        equals(other: { toString(): string } | undefined) {
            return other?.toString() === name;
        },
    });
    const stub = (name: string) => {
        const call = async (method: string, args: unknown[]) => {
            const res = await rpc("do.call", { name, method, args });
            if (res.error) throw new Error(res.error);
            if (res.status !== undefined) {
                return new Response(res.body ?? "", { status: res.status });
            }
            return res.result;
        };
        return new Proxy({ id: idOf(name) }, {
            get(target, prop) {
                if (prop === "id") return target.id;
                if (prop === "fetch") {
                    return async (input: RequestInfo, init?: RequestInit) => {
                        const request = input instanceof Request ? input : new Request(input, init);
                        const body = await request.text();
                        return call("__fetch", [{
                            url: request.url,
                            method: request.method,
                            body,
                        }]);
                    };
                }
                if (typeof prop === "symbol") return undefined;
                return (...args: unknown[]) => call(prop, args);
            },
        });
    };
    return {
        idFromName: idOf,
        idFromString: idOf,
        newUniqueId: () => idOf(crypto.randomUUID()),
        get: (id: { toString(): string }) => stub(id.toString()),
        getByName: (name: string) => stub(name),
        jurisdiction: () => {
            throw new Error("jurisdiction is not used by the daily cap");
        },
    };
}

type Seed = {
    settings?: Record<string, string>;
    senders?: Array<{ address: string; balance: number }>;
};

class MemoryD1 {
    private settings = new Map<string, string>();
    private addresses: Array<{ id: number; name: string }> = [];
    private senders = new Map<string, { balance: number; enabled: number }>();
    private sendbox: Array<{ address: string; raw: string }> = [];
    private users: Array<{ email: string }> = [];
    private nextAddressId = 1;

    constructor(seed?: Seed) {
        for (const [key, value] of Object.entries(seed?.settings || {})) {
            this.settings.set(key, value);
        }
        for (const sender of seed?.senders || []) {
            this.senders.set(sender.address, { balance: sender.balance, enabled: 1 });
        }
    }

    createdAddresses(): string[] {
        return this.addresses.map((row) => row.name);
    }

    createdUsers(): string[] {
        return this.users.map((row) => row.email);
    }

    prepare(sql: string) {
        const normalized = sql.replace(/\s+/g, " ").trim();
        return {
            bind: (...args: unknown[]) => ({
                run: async () => this.run(normalized, args),
                first: async (column?: string) => this.first(normalized, args, column),
            }),
        };
    }

    private first(sql: string, args: unknown[], column?: string): unknown {
        if (sql.startsWith("SELECT value FROM settings")) {
            const value = this.settings.get(String(args[0]));
            if (value === undefined) return null;
            return column ? value : { value };
        }
        if (sql.startsWith("SELECT id FROM address where name")) {
            const row = this.addresses.find((item) => item.name === args[0]);
            if (!row) return null;
            return column ? row.id : row;
        }
        if (sql.startsWith("SELECT balance FROM address_sender")) {
            const row = this.senders.get(String(args[0]));
            if (!row || row.enabled !== 1) return null;
            return column ? row.balance : row;
        }
        if (sql.startsWith("SELECT id FROM users")) {
            return null;
        }
        throw new Error(`Unhandled D1 first: ${sql}`);
    }

    private run(sql: string, args: unknown[]): { success: boolean } {
        if (sql.startsWith("INSERT INTO address(name)")) {
            const name = String(args[0]);
            if (this.addresses.some((item) => item.name === name)) {
                throw new Error("UNIQUE constraint failed: address.name");
            }
            this.addresses.push({ id: this.nextAddressId++, name });
            return { success: true };
        }
        if (sql.startsWith("UPDATE address SET updated_at")) {
            return { success: true };
        }
        if (sql.startsWith("UPDATE address_sender SET balance = balance - 1")) {
            const row = this.senders.get(String(args[0]));
            if (row) row.balance -= 1;
            return { success: true };
        }
        if (sql.startsWith("INSERT INTO sendbox")) {
            this.sendbox.push({ address: String(args[0]), raw: String(args[1]) });
            return { success: true };
        }
        if (sql.startsWith("INSERT INTO users")) {
            const email = String(args[0]);
            if (this.users.some((item) => item.email === email)) {
                throw new Error("UNIQUE constraint failed: users.user_email");
            }
            this.users.push({ email });
            return { success: true };
        }
        throw new Error(`Unhandled D1 run: ${sql}`);
    }
}

type RunMessage = {
    id: number;
    requests: Array<{ method: string; path: string; headers?: Record<string, string>; body?: unknown }>;
    serialGapMs?: number;
    ip: string;
    seed?: Seed;
    env: Record<string, unknown>;
};

const realFetch = globalThis.fetch.bind(globalThis);
let resendCalls = 0;
globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string"
        ? input
        : input instanceof URL
            ? input.toString()
            : input.url;
    if (url.startsWith("https://api.resend.com/")) {
        resendCalls += 1;
        return new Response(JSON.stringify({ id: "test-message" }), {
            status: 200,
            headers: { "content-type": "application/json" },
        });
    }
    return realFetch(input, init);
};

function summarize(status: number, text: string): { status: number; address?: string; error?: string } {
    if (status === 200) {
        try {
            const parsed = JSON.parse(text) as { address?: string };
            return parsed.address ? { status, address: parsed.address } : { status };
        } catch {
            return { status };
        }
    }
    return { status, error: text.slice(0, 240) };
}

async function run(msg: RunMessage) {
    const started = resendCalls;
    const db = new MemoryD1(msg.seed);
    const env = {
        ...msg.env,
        DB: db,
        KV: platformKv(),
        DAILY_CAP: durableObjectNamespace(),
    };
    const results = [];
    for (let i = 0; i < msg.requests.length; i++) {
        if (msg.serialGapMs && i > 0) {
            await new Promise((resolve) => setTimeout(resolve, msg.serialGapMs));
        }
        const spec = msg.requests[i];
        const headers = new Headers(spec.headers || {});
        headers.set("cf-connecting-ip", msg.ip);
        if (spec.body !== undefined && !headers.has("content-type")) {
            headers.set("content-type", "application/json");
        }
        const request = new Request(`https://temp.test${spec.path}`, {
            method: spec.method,
            headers,
            body: spec.body === undefined ? undefined : JSON.stringify(spec.body),
        });
        try {
            const response = await app.fetch(request, env);
            const text = await response.text();
            results.push(summarize(response.status, text));
        } catch (error) {
            results.push({ status: 0, error: (error as Error).message });
        }
    }
    return {
        results,
        addresses: db.createdAddresses(),
        users: db.createdUsers(),
        resendCalls: resendCalls - started,
    };
}

parentPort!.postMessage({ type: "ready" });
