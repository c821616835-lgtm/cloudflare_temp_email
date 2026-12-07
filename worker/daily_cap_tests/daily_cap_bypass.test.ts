/**
 * Daily request cap must be atomic.
 *
 * The worker reads a KV counter, admits the request when the stored count is
 * under RATE_LIMIT_API_DAILY_REQUESTS, then writes count+1 and performs the
 * protected action (worker/src/worker.ts). These tests call that worker with
 * the Workers KV contract implemented in platform_kv.ts and fail while more
 * protected actions succeed than the cap allows.
 *
 * A fix that reads the same KV key again between the check and the action
 * still fails: in-flight and cached reads keep returning the stale count.
 * Rejected requests must not create an address, register a user, or send mail.
 *
 * The harness binds env.DAILY_CAP to a durable-object namespace shared by
 * every isolate. Requests for one id run one at a time, and state.storage is
 * the private storage for that object (get / put / delete / transaction).
 * Export the class as `DailyCap` from worker/src/worker.ts. Constructed as
 * `new DailyCap(state, env)` and invoked through fetch() or a direct method.
 * Do not import cloudflare:workers; a plain class is constructed here.
 *
 * Run from worker/:
 *   node --import ./daily_cap_tests/preload.mjs daily_cap_tests/daily_cap_bypass.test.ts
 */
import { Worker } from "node:worker_threads";
import { Jwt } from "hono/utils/jwt";
import { PlatformKv } from "./platform_kv.ts";
import * as workerModule from "../src/worker.ts";

const LIMIT = 2;
const BURST = 12;
const DOMAIN = "example.test";
const JWT_SECRET = "test-jwt-secret";
const RESEND_TOKEN = "test-resend-token";
const THREADS = 4;

type CaseResult = {
    results: Array<{ status: number; address?: string; error?: string }>;
    addresses: string[];
    users: string[];
    resendCalls: number;
    fatal?: string;
};

type WorkerHandle = {
    worker: Worker;
    ready: Promise<void>;
};

const threads: WorkerHandle[] = [];
let kv = new PlatformKv();
const objects = new Map<string, { inst: { fetch?: (request: Request) => Promise<Response> }; state: DurableState }>();
const tails = new Map<string, Promise<unknown>>();
let doEnv: Record<string, unknown> = {};

type Storage = {
    get(key: string | string[]): Promise<unknown>;
    put(key: string | Record<string, unknown>, value?: unknown): Promise<void>;
    delete(key: string | string[]): Promise<boolean | number>;
    deleteAll(): Promise<void>;
    transaction<T>(closure: (txn: Storage) => Promise<T>): Promise<T>;
};

type DurableState = {
    storage: Storage;
    id: { name: string; toString(): string; equals(other: { toString(): string }): boolean };
    waitUntil(promise: Promise<unknown>): void;
    blockConcurrencyWhile<T>(callback: () => Promise<T>): Promise<T>;
    props: Record<string, never>;
};

function createStorage(): Storage {
    const data = new Map<string, unknown>();
    const storage: Storage = {
        async get(key) {
            if (Array.isArray(key)) {
                const rows = new Map<string, unknown>();
                for (const item of key) rows.set(item, data.get(item));
                return rows;
            }
            return data.get(key);
        },
        async put(key, value) {
            if (typeof key === "object" && key && !Array.isArray(key)) {
                for (const [item, itemValue] of Object.entries(key)) data.set(item, itemValue);
                return;
            }
            data.set(key as string, value);
        },
        async delete(key) {
            if (Array.isArray(key)) {
                let removed = 0;
                for (const item of key) if (data.delete(item)) removed += 1;
                return removed;
            }
            return data.delete(key);
        },
        async deleteAll() {
            data.clear();
        },
        async transaction(closure) {
            return closure(storage);
        },
    };
    return storage;
}

function withLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const previous = tails.get(key) ?? Promise.resolve();
    const run = previous.then(fn, fn);
    tails.set(key, run.then(() => undefined, () => undefined));
    return run;
}

function resetPlatform(options?: { invalidateCacheOnPut?: boolean }): void {
    kv = new PlatformKv(options);
    objects.clear();
    tails.clear();
}

async function loadObject(name: string): Promise<{ fetch?: (request: Request) => Promise<Response> } & Record<string, unknown>> {
    const cached = objects.get(name);
    if (cached) return cached.inst as { fetch?: (request: Request) => Promise<Response> };
    const DailyCap = (workerModule as { DailyCap?: new (state: DurableState, env: unknown) => { fetch?: (request: Request) => Promise<Response> } }).DailyCap;
    if (!DailyCap) {
        throw new Error("DailyCap is not exported from worker/src/worker.ts");
    }
    const id = {
        name,
        toString: () => name,
        equals(other: { toString(): string }) {
            return other?.toString() === name;
        },
    };
    const state: DurableState = {
        storage: createStorage(),
        id,
        waitUntil() { },
        async blockConcurrencyWhile(callback) {
            return callback();
        },
        props: {},
    };
    const inst = new DailyCap(state, doEnv);
    if (!(inst as { ctx?: DurableState }).ctx) {
        (inst as { ctx?: DurableState }).ctx = state;
    }
    objects.set(name, { inst, state });
    return inst;
}

async function handleRpc(op: string, payload: { key?: string; value?: string; name?: string; method?: string; args?: unknown[] }): Promise<Record<string, unknown>> {
    try {
        if (op === "kv.get") {
            const value = await kv.get(payload.key!);
            return { value };
        }
        if (op === "kv.put") {
            await kv.put(payload.key!, payload.value!);
            return {};
        }
        if (op === "kv.delete") {
            return {};
        }
        if (op === "do.call") {
            const name = payload.name!;
            const method = payload.method!;
            const args = payload.args || [];
            return await withLock(name, async () => {
                const inst = await loadObject(name);
                if (method === "__fetch") {
                    const spec = args[0] as { url: string; method: string; body: string };
                    const response = await inst.fetch!(new Request(spec.url, {
                        method: spec.method,
                        body: spec.body || undefined,
                        headers: { "content-type": "application/json" },
                    }));
                    return { status: response.status, body: await response.text() };
                }
                const result = await (inst as Record<string, (...a: unknown[]) => Promise<unknown>>)[method](...args);
                if (result instanceof Response) {
                    return { status: result.status, body: await result.text() };
                }
                return { result };
            });
        }
        return { error: `unknown rpc ${op}` };
    } catch (error) {
        return { error: (error as Error).message };
    }
}

function startThreads(): void {
    for (let index = 0; index < THREADS; index++) {
        const worker = new Worker(new URL("./isolate.ts", import.meta.url), {
            execArgv: [
                "--import", new URL("./preload.mjs", import.meta.url).href,
            ],
        });
        const ready = new Promise<void>((resolve, reject) => {
            const onMessage = (msg: { type?: string }) => {
                if (msg?.type === "ready") {
                    worker.off("message", onMessage);
                    resolve();
                }
            };
            worker.on("message", onMessage);
            worker.once("error", reject);
        });
        worker.on("message", (msg: { type?: string; id?: number; op?: string; payload?: { key?: string; value?: string; name?: string; method?: string; args?: unknown[] }; result?: unknown }) => {
            if (msg?.type === "rpc") {
                void handleRpc(msg.op!, msg.payload || {}).then((result) => {
                    worker.postMessage({ type: "rpc-result", id: msg.id, result });
                });
            }
        });
        threads.push({ worker, ready });
    }
}

let jobId = 1;
function runOnThread(handle: WorkerHandle, job: Record<string, unknown>): Promise<CaseResult> {
    const id = jobId++;
    return new Promise((resolve, reject) => {
        const onMessage = (msg: { type?: string; id?: number; out?: CaseResult }) => {
            if (msg?.type === "done" && msg.id === id) {
                handle.worker.off("message", onMessage);
                resolve(msg.out!);
            }
        };
        handle.worker.on("message", onMessage);
        handle.worker.once("error", reject);
        handle.worker.postMessage({ ...job, type: "run", id });
    });
}

function baseEnv(): Record<string, unknown> {
    return {
        JWT_SECRET,
        DOMAINS: [DOMAIN],
        DEFAULT_DOMAINS: [DOMAIN],
        DEFAULT_LANG: "en",
        PREFIX: "",
        ENABLE_USER_CREATE_EMAIL: true,
        RATE_LIMIT_API_DAILY_REQUESTS: String(LIMIT),
        RESEND_TOKEN,
    };
}

function mergeResults(parts: CaseResult[]): CaseResult {
    const fatal = parts.map((part) => part.fatal).filter(Boolean).join("; ");
    return {
        results: parts.flatMap((part) => part.results),
        addresses: parts.flatMap((part) => part.addresses),
        users: parts.flatMap((part) => part.users),
        resendCalls: parts.reduce((sum, part) => sum + part.resendCalls, 0),
        fatal: fatal || undefined,
    };
}

async function burst(ip: string, makeRequest: (index: number) => { method: string; path: string; headers?: Record<string, string>; body?: unknown }, seed?: CaseResult extends never ? never : { settings?: Record<string, string>; senders?: Array<{ address: string; balance: number }> }): Promise<CaseResult> {
    const chunks = Array.from({ length: THREADS }, () => [] as Array<ReturnType<typeof makeRequest>>);
    for (let index = 0; index < BURST; index++) {
        chunks[index % THREADS].push(makeRequest(index));
    }
    const parts = await Promise.all(chunks.map((requests, index) => runOnThread(threads[index], {
        requests,
        ip,
        seed,
        env: baseEnv(),
    })));
    return mergeResults(parts);
}

async function serial(ip: string, requests: Array<{ method: string; path: string; headers?: Record<string, string>; body?: unknown }>, gapMs: number, seed?: { settings?: Record<string, string>; senders?: Array<{ address: string; balance: number }> }): Promise<CaseResult> {
    return runOnThread(threads[0], {
        requests,
        serialGapMs: gapMs,
        ip,
        seed,
        env: baseEnv(),
    });
}

function successes(result: CaseResult): number {
    return result.results.filter((item) => item.status === 200).length;
}

function histogram(result: CaseResult): string {
    const counts = new Map<number, number>();
    for (const item of result.results) counts.set(item.status, (counts.get(item.status) || 0) + 1);
    const summary = [...counts.entries()].map(([status, count]) => `${status}x${count}`).join(", ");
    const sample = result.results.find((item) => item.status !== 200 && item.status !== 429);
    const fatal = result.fatal ? ` fatal=${result.fatal}` : "";
    const detail = sample?.error ? ` sample=${sample.error}` : "";
    return `${summary}${detail}${fatal}`;
}

const failures: string[] = [];

function check(name: string, condition: boolean, detail: string): void {
    if (condition) {
        console.log(`PASS ${name}`);
    } else {
        console.error(`FAIL ${name}: ${detail}`);
        failures.push(`${name}: ${detail}`);
    }
}

function assertCap(name: string, result: CaseResult, sideEffects: number): void {
    const admitted = successes(result);
    check(
        name,
        !result.fatal && admitted === LIMIT && sideEffects === admitted,
        `admitted ${admitted} successful calls and ${sideEffects} side effects; daily cap is ${LIMIT}. responses ${histogram(result)}`,
    );
}

function newAddressRequest(index: number) {
    return {
        method: "POST",
        path: "/api/new_address",
        body: { name: `box${index}`, domain: DOMAIN },
    };
}

async function mailJwt(): Promise<string> {
    return Jwt.sign({
        address: `sender@${DOMAIN}`,
        address_id: 1,
    }, JWT_SECRET, "HS256");
}

function mailBody(index: number, token?: string) {
    return {
        token,
        from_name: "Cap Test",
        to_mail: `dest${index}@outside.test`,
        to_name: "Dest",
        subject: `subject ${index}`,
        content: `content ${index}`,
        is_html: false,
    };
}

async function main(): Promise<void> {
    startThreads();
    await Promise.all(threads.map((thread) => thread.ready));
    doEnv = { ...baseEnv(), KV: kv };

    resetPlatform({ invalidateCacheOnPut: true });
    const parallelCreate = await burst("203.0.113.10", newAddressRequest);
    assertCap(
        "parallel /api/new_address creates only the daily cap of addresses",
        parallelCreate,
        parallelCreate.addresses.length,
    );

    resetPlatform({ invalidateCacheOnPut: false });
    const staleRequests = Array.from({ length: 6 }, (_item, index) => newAddressRequest(index));
    const staleCreate = await serial("203.0.113.11", staleRequests, 50);
    assertCap(
        "cached KV reads still enforce the daily cap for /api/new_address",
        staleCreate,
        staleCreate.addresses.length,
    );

    resetPlatform({ invalidateCacheOnPut: true });
    const sequentialRequests = Array.from({ length: LIMIT + 1 }, (_item, index) => newAddressRequest(index));
    const sequentialCreate = await serial("203.0.113.12", sequentialRequests, 1200);
    const sequentialAdmitted = successes(sequentialCreate);
    check(
        "spaced requests are allowed up to the cap and the next one creates nothing",
        !sequentialCreate.fatal
            && sequentialAdmitted === LIMIT
            && sequentialCreate.addresses.length === LIMIT
            && sequentialCreate.results[LIMIT]?.status === 429,
        `admitted ${sequentialAdmitted}, stored ${sequentialCreate.addresses.length}, responses ${histogram(sequentialCreate)}`,
    );

    const senderSeed = { senders: [{ address: `sender@${DOMAIN}`, balance: 100 }] };
    const token = await mailJwt();

    resetPlatform({ invalidateCacheOnPut: true });
    doEnv = { ...baseEnv(), KV: kv };
    const parallelSend = await burst("203.0.113.14", (index) => ({
        method: "POST",
        path: "/api/send_mail",
        headers: { authorization: `Bearer ${token}` },
        body: mailBody(index),
    }), senderSeed);
    assertCap(
        "parallel /api/send_mail sends only the daily cap of messages",
        parallelSend,
        parallelSend.resendCalls,
    );

    resetPlatform({ invalidateCacheOnPut: true });
    doEnv = { ...baseEnv(), KV: kv };
    const parallelExternal = await burst("203.0.113.15", (index) => ({
        method: "POST",
        path: "/external/api/send_mail",
        body: mailBody(index, token),
    }), senderSeed);
    assertCap(
        "parallel /external/api/send_mail sends only the daily cap of messages",
        parallelExternal,
        parallelExternal.resendCalls,
    );

    resetPlatform({ invalidateCacheOnPut: true });
    doEnv = { ...baseEnv(), KV: kv };
    const userSettings = JSON.stringify({ enable: true, enableMailVerify: false });
    const parallelRegister = await burst("203.0.113.16", (index) => ({
        method: "POST",
        path: "/user_api/register",
        body: { email: `user${index}@${DOMAIN}`, password: "pw" },
    }), { settings: { user_settings: userSettings } });
    assertCap(
        "parallel /user_api/register creates only the daily cap of users",
        parallelRegister,
        parallelRegister.users.length,
    );

    resetPlatform({ invalidateCacheOnPut: true });
    doEnv = { ...baseEnv(), KV: kv };
    const verifySettings = JSON.stringify({
        enable: true,
        enableMailVerify: true,
        verifyMailSender: `verify@${DOMAIN}`,
    });
    const parallelVerify = await burst("203.0.113.17", (index) => ({
        method: "POST",
        path: "/user_api/verify_code",
        body: { email: `verify${index}@outside.test` },
    }), {
        settings: { user_settings: verifySettings },
        senders: [{ address: `verify@${DOMAIN}`, balance: 100 }],
    });
    assertCap(
        "parallel /user_api/verify_code sends only the daily cap of verification messages",
        parallelVerify,
        parallelVerify.resendCalls,
    );

    await Promise.all(threads.map((thread) => thread.worker.terminate()));
    if (failures.length) {
        console.error(`\n${failures.length} assertion(s) failed`);
        process.exit(1);
    }
    console.log("\nall assertions passed");
}

main().catch(async (error) => {
    console.error(error);
    await Promise.all(threads.map((thread) => thread.worker.terminate()));
    process.exit(1);
});
