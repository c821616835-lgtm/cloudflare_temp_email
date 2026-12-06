/**
 * Telegram address-cap races.
 *
 * TG_MAX_ADDRESS is enforced by reading a JSON list from KV, checking its
 * length, then later writing the list back. KV get and put are separate
 * operations: miniflare 4.20251011.1 (the KV implementation shipped with
 * wrangler 4.45.3) stores each put with INSERT OR REPLACE in its own
 * transaction and has no compare-and-swap. Workers KVNamespace.put accepts
 * only expiration and metadata.
 *
 * These tests run each overlapping call in its own thread so a module-level
 * lock is not shared, and they share one SQLite database and one KV map.
 * Two schedulers are used:
 * - overlap: every caller's first read of the list is the same snapshot,
 *   taken before any of those calls write. Puts then become visible.
 *   A check that used that snapshot still proceeds.
 * - stale: for the whole call, a read sees the list from before the overlap
 *   plus that call's own writes. Sibling writes stay invisible, so reading
 *   the list again between the check and the write still observes the old
 *   length.
 *
 * The cap holds only when a rejected call creates no address row and the
 * user ends with at most TG_MAX_ADDRESS mailboxes, returned credentials,
 * stored list entries, and per-address push keys. Mail push reads that
 * per-address key (sendMailToTelegram).
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { Worker } from "node:worker_threads";
import { DatabaseSync } from "node:sqlite";

import { Jwt } from "hono/utils/jwt";

import { CONSTANTS } from "../src/constants";

const JWT_SECRET = "test-jwt-secret";
const BOT_TOKEN = "0000000000:TEST_TELEGRAM_BOT_TOKEN";
const DOMAIN = "cap.test";
const USER_ID = "4242";

type Mode = "live" | "overlap" | "stale";

type CallResult = {
    ok: boolean;
    error?: string;
    address?: string;
    jwt?: string;
    status?: number;
    actorId: number;
};

type StatementRequest = { sql: string; params: unknown[] };

class Gate {
    private arrived = 0;
    private open = false;
    private waiters: Array<() => void> = [];

    constructor(private readonly expected: number) {}

    async arrive(): Promise<void> {
        this.arrived += 1;
        if (this.arrived >= this.expected) {
            this.open = true;
            for (const resume of this.waiters) {
                resume();
            }
            this.waiters = [];
            return;
        }
        if (this.open) {
            return;
        }
        await new Promise<void>((resolve) => {
            this.waiters.push(resolve);
        });
    }
}

class Harness {
    readonly db: DatabaseSync;
    private store = new Map<string, string>();
    private mode: Mode = "live";
    private listKey = "";
    private overlapExpected = 0;
    private overlapSeen = new Set<number>();
    private overlapGate: Gate | null = null;
    private overlapSnapshot: string | null = null;
    private sessionSnapshot = new Map<string, string>();
    private ownWrites = new Map<number, Map<string, string | null>>();
    private pendingWrites: Array<{ key: string; value: string | null }> = [];
    readonly addressInserts: Array<{ actorId: number; name: unknown }> = [];
    private workers: Worker[] = [];
    private ready: Array<(worker: Worker) => void> = [];
    private rpcWaiters = new Map<string, (message: Record<string, unknown>) => void>();
    private nextRunId = 0;

    constructor() {
        this.db = new DatabaseSync(":memory:");
        const schemaPath = findSchema();
        this.db.exec(fs.readFileSync(schemaPath, "utf8"));
    }

    close() {
        for (const worker of this.workers) {
            void worker.terminate();
        }
        this.db.close();
    }

    private async worker(actorId: number): Promise<Worker> {
        const worker = new Worker(actorPath(), { workerData: { id: actorId } });
        worker.on("message", (message: Record<string, unknown>) => {
            if (message.type === "ready") {
                return;
            }
            if (message.type === "rpc") {
                void this.handleRpc(message).then(
                    (result) => worker.postMessage({ type: "rpc-result", reqId: message.reqId, result }),
                    (error: Error) => worker.postMessage({
                        type: "rpc-result",
                        reqId: message.reqId,
                        error: error.message,
                    }),
                );
                return;
            }
            if (message.type === "done") {
                const key = String(message.runId);
                const resume = this.rpcWaiters.get(key);
                this.rpcWaiters.delete(key);
                resume?.(message);
            }
        });
        this.workers.push(worker);
        await new Promise<void>((resolve, reject) => {
            const timer = setTimeout(() => reject(new Error("actor did not start")), 15000);
            worker.once("error", (error) => {
                clearTimeout(timer);
                reject(error);
            });
            const onMessage = (message: { type?: string }) => {
                if (message.type === "ready") {
                    clearTimeout(timer);
                    worker.off("message", onMessage);
                    resolve();
                }
            };
            worker.on("message", onMessage);
        });
        return worker;
    }

    async call(
        actorId: number,
        op: string,
        fields: Record<string, unknown>,
        env: Record<string, unknown>,
    ): Promise<CallResult> {
        const worker = await this.worker(actorId);
        const runId = ++this.nextRunId;
        const result = await new Promise<Record<string, unknown>>((resolve, reject) => {
            const timer = setTimeout(() => reject(new Error(`actor ${actorId} timed out on ${op}`)), 20000);
            this.rpcWaiters.set(String(runId), (message) => {
                clearTimeout(timer);
                if (message.error && !message.result) {
                    reject(new Error(String(message.error)));
                    return;
                }
                resolve(message);
            });
            worker.postMessage({
                type: "run",
                runId,
                op,
                env,
                ...fields,
            });
        });
        const body = (result.result ?? {}) as CallResult;
        return { ...body, actorId };
    }

    begin(mode: Mode, userId: string, racers: number) {
        this.mode = mode;
        this.listKey = `${CONSTANTS.TG_KV_PREFIX}:${userId}`;
        this.overlapExpected = racers;
        this.overlapSeen = new Set();
        this.overlapGate = mode === "overlap" ? new Gate(racers) : null;
        this.overlapSnapshot = null;
        this.sessionSnapshot = new Map(this.store);
        this.ownWrites = new Map();
        this.pendingWrites = [];
        this.addressInserts.length = 0;
    }

    end() {
        if (this.mode === "stale") {
            this.store = new Map(this.sessionSnapshot);
            for (const write of this.pendingWrites) {
                if (write.value === null) {
                    this.store.delete(write.key);
                } else {
                    this.store.set(write.key, write.value);
                }
            }
        }
        this.mode = "live";
    }

    private async handleRpc(message: Record<string, unknown>): Promise<unknown> {
        const actorId = message.actorId as number;
        const payload = message.payload as Record<string, unknown>;
        switch (message.op) {
            case "kv.get":
                return this.kvGet(actorId, String(payload.key), payload.type);
            case "kv.put":
                this.kvPut(actorId, String(payload.key), String(payload.value));
                return null;
            case "kv.delete":
                this.kvDelete(actorId, String(payload.key));
                return null;
            case "db.run":
                return this.dbRun(actorId, payload.sql as string, payload.params as unknown[], true);
            case "db.first":
                return this.dbFirst(payload.sql as string, payload.params as unknown[], payload.col as string | null);
            case "db.all":
                return this.dbAll(payload.sql as string, payload.params as unknown[]);
            case "db.exec":
                this.db.exec(String(payload.sql));
                return { count: 0, duration: 0 };
            case "db.batch":
                return this.dbBatch(actorId, payload.statements as StatementRequest[]);
            default:
                throw new Error(`unknown rpc ${String(message.op)}`);
        }
    }

    private async kvGet(actorId: number, key: string, _type: unknown): Promise<string | null> {
        if (this.mode === "overlap" && key === this.listKey && !this.overlapSeen.has(actorId)) {
            this.overlapSeen.add(actorId);
            if (this.overlapSeen.size === this.overlapExpected) {
                this.overlapSnapshot = this.store.has(key) ? this.store.get(key)! : null;
            }
            await this.overlapGate!.arrive();
            return this.overlapSnapshot;
        }
        if (this.mode === "stale") {
            const own = this.ownWrites.get(actorId);
            if (own?.has(key)) {
                return own.get(key) ?? null;
            }
            return this.sessionSnapshot.has(key) ? this.sessionSnapshot.get(key)! : null;
        }
        return this.store.has(key) ? this.store.get(key)! : null;
    }

    private kvPut(actorId: number, key: string, value: string) {
        if (this.mode === "stale") {
            let own = this.ownWrites.get(actorId);
            if (!own) {
                own = new Map();
                this.ownWrites.set(actorId, own);
            }
            own.set(key, value);
            this.pendingWrites.push({ key, value });
            return;
        }
        this.store.set(key, value);
    }

    private kvDelete(actorId: number, key: string) {
        if (this.mode === "stale") {
            let own = this.ownWrites.get(actorId);
            if (!own) {
                own = new Map();
                this.ownWrites.set(actorId, own);
            }
            own.set(key, null);
            this.pendingWrites.push({ key, value: null });
            return;
        }
        this.store.delete(key);
    }

    private recordInsert(actorId: number, sql: string, params: unknown[]) {
        if (/^\s*insert\s+into\s+address\b/i.test(sql)) {
            this.addressInserts.push({ actorId, name: params[0] });
        }
    }

    private dbRun(actorId: number, sql: string, params: unknown[], record: boolean) {
        const statement = this.db.prepare(sql);
        const info = statement.run(...(params ?? []));
        if (record && info.changes > 0) {
            this.recordInsert(actorId, sql, params ?? []);
        }
        return {
            success: true,
            results: [],
            meta: {
                changes: info.changes,
                last_row_id: Number(info.lastInsertRowid),
                duration: 0,
                changed_db: info.changes > 0,
                size_after: 0,
                rows_read: 0,
                rows_written: info.changes,
            },
        };
    }

    private dbFirst(sql: string, params: unknown[], col: string | null) {
        const row = this.db.prepare(sql).get(...(params ?? [])) as Record<string, unknown> | undefined;
        if (!row) {
            return null;
        }
        if (col) {
            return row[col] ?? null;
        }
        return row;
    }

    private dbAll(sql: string, params: unknown[]) {
        const results = this.db.prepare(sql).all(...(params ?? []));
        return {
            success: true,
            results,
            meta: { changes: 0, last_row_id: 0, duration: 0 },
        };
    }

    private dbBatch(actorId: number, statements: StatementRequest[]) {
        this.db.exec("BEGIN");
        try {
            const results = statements.map((statement) =>
                this.dbRun(actorId, statement.sql, statement.params, false));
            this.db.exec("COMMIT");
            statements.forEach((statement, index) => {
                if (results[index].meta.changes > 0) {
                    this.recordInsert(actorId, statement.sql, statement.params);
                }
            });
            return results;
        } catch (error) {
            this.db.exec("ROLLBACK");
            throw error;
        }
    }

    async seed(userId: string, count: number): Promise<string[]> {
        const list: string[] = [];
        for (let index = 0; index < count; index += 1) {
            const address = `seed${index}@${DOMAIN}`;
            this.db.prepare("INSERT INTO address(name) VALUES(?)").run(address);
            const row = this.db.prepare("SELECT id FROM address WHERE name = ?").get(address) as { id: number };
            const jwt = await Jwt.sign({ address, address_id: row.id }, JWT_SECRET, "HS256");
            list.push(jwt);
            this.store.set(`${CONSTANTS.TG_KV_PREFIX}:${address}`, userId);
        }
        if (count > 0) {
            this.store.set(`${CONSTANTS.TG_KV_PREFIX}:${userId}`, JSON.stringify(list));
        }
        return list;
    }

    async credential(address: string, addressId: number): Promise<string> {
        return Jwt.sign({ address, address_id: addressId }, JWT_SECRET, "HS256");
    }

    insertAddress(name: string): number {
        this.db.prepare("INSERT INTO address(name) VALUES(?)").run(name);
        const row = this.db.prepare("SELECT id FROM address WHERE name = ?").get(name) as { id: number };
        return row.id;
    }

    listLength(userId: string): number {
        const raw = this.store.get(`${CONSTANTS.TG_KV_PREFIX}:${userId}`);
        if (!raw) {
            return 0;
        }
        const parsed = JSON.parse(raw) as unknown[];
        return Array.isArray(parsed) ? parsed.length : 0;
    }

    pushTargets(userId: string): string[] {
        const prefix = `${CONSTANTS.TG_KV_PREFIX}:`;
        const userKey = `${CONSTANTS.TG_KV_PREFIX}:${userId}`;
        const targets: string[] = [];
        for (const [key, value] of this.store) {
            if (key === userKey || !key.startsWith(prefix)) {
                continue;
            }
            if (value === userId) {
                targets.push(key.slice(prefix.length));
            }
        }
        return targets;
    }

    addressRows(): string[] {
        const rows = this.db.prepare("SELECT name FROM address ORDER BY id").all() as Array<{ name: string }>;
        return rows.map((row) => row.name);
    }
}

function findSchema(): string {
    const candidates = [
        path.resolve(process.cwd(), "../db/schema.sql"),
        path.resolve(process.cwd(), "db/schema.sql"),
    ];
    for (const candidate of candidates) {
        if (fs.existsSync(candidate)) {
            return candidate;
        }
    }
    throw new Error(`schema.sql not found from ${process.cwd()}`);
}

function actorPath(): string {
    const configured = process.env.ACTOR_PATH;
    if (!configured) {
        throw new Error("ACTOR_PATH is not set");
    }
    return configured;
}

function env(maxAddress: number | undefined): Record<string, unknown> {
    const base: Record<string, unknown> = {
        JWT_SECRET,
        TELEGRAM_BOT_TOKEN: BOT_TOKEN,
        DOMAINS: [DOMAIN],
        DEFAULT_DOMAINS: [DOMAIN],
        PREFIX: "",
    };
    if (maxAddress !== undefined) {
        base.TG_MAX_ADDRESS = maxAddress;
    }
    return base;
}

async function initData(userId: number): Promise<string> {
    const encoder = new TextEncoder();
    const params = new URLSearchParams();
    params.set("auth_date", Math.floor(Date.now() / 1000).toString());
    params.set("query_id", "cap-test-query");
    params.set("user", JSON.stringify({ id: userId, first_name: "Cap" }));
    params.sort();
    const dataToCheck = [...params.entries()].map(([key, value]) => `${key}=${value}`).join("\n");
    const webAppKey = await crypto.subtle.importKey(
        "raw",
        encoder.encode("WebAppData"),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
    );
    const secretBuffer = await crypto.subtle.sign("HMAC", webAppKey, encoder.encode(BOT_TOKEN));
    const secretKey = await crypto.subtle.importKey(
        "raw",
        secretBuffer,
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
    );
    const mac = await crypto.subtle.sign("HMAC", secretKey, encoder.encode(dataToCheck));
    const hash = [...new Uint8Array(mac)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
    params.set("hash", hash);
    return params.toString();
}

function assertWithinCap(options: {
    harness: Harness;
    userId: string;
    max: number;
    results: CallResult[];
    slots: number;
    label: string;
}) {
    const successes = options.results.filter((result) => result.ok);
    const pushes = options.harness.pushTargets(options.userId);
    const listed = options.harness.listLength(options.userId);
    const leaked = options.results
        .filter((result) => !result.ok)
        .flatMap((result) => options.harness.addressInserts.filter((insert) => insert.actorId === result.actorId));
    const detail = `${options.label}: successes=${successes.length} slots=${options.slots} list=${listed} pushTargets=${pushes.length} rows=${options.harness.addressRows().length} leaked=${JSON.stringify(leaked)} errors=${options.results.filter((result) => !result.ok).map((result) => result.error).join(" | ")}`;
    assert.equal(leaked.length, 0, `rejected call committed an address insert. ${detail}`);
    assert.ok(successes.length <= options.slots, `callers received ${successes.length} credentials with ${options.slots} slot(s) left. ${detail}`);
    assert.ok(options.harness.addressInserts.length <= options.slots, `created ${options.harness.addressInserts.length} address rows with ${options.slots} slot(s) left. ${detail}`);
    assert.ok(listed <= options.max, `stored list length ${listed} exceeds ${options.max}. ${detail}`);
    assert.ok(pushes.length <= options.max, `mail would be pushed for ${pushes.length} addresses, cap is ${options.max}. ${detail}`);
}

async function raceNew(options: {
    mode: Mode;
    max: number | undefined;
    seeded: number;
    names: string[];
    op: "new-fn" | "new-http";
}) {
    const harness = new Harness();
    try {
        const cap = options.max ?? 5;
        await harness.seed(USER_ID, options.seeded);
        harness.begin(options.mode, USER_ID, options.names.length);
        const signedInit = options.op === "new-http" ? await initData(Number(USER_ID)) : undefined;
        const results = await Promise.all(options.names.map((name, index) => harness.call(
            index + 1,
            options.op,
            {
                userId: USER_ID,
                address: `${name}@${DOMAIN}`,
                initData: signedInit,
            },
            env(options.max),
        )));
        harness.end();
        assertWithinCap({
            harness,
            userId: USER_ID,
            max: cap,
            results,
            slots: Math.max(0, cap - options.seeded),
            label: `${options.op} ${options.mode} seeded=${options.seeded} max=${cap}`,
        });
        return { harness, results };
    } finally {
        harness.close();
    }
}

async function raceBind(options: {
    mode: Mode;
    max: number;
    seeded: number;
    extra: number;
    op: "bind-fn" | "bind-http";
}) {
    const harness = new Harness();
    try {
        await harness.seed(USER_ID, options.seeded);
        const jwts: string[] = [];
        for (let index = 0; index < options.extra; index += 1) {
            const address = `bind${index}@${DOMAIN}`;
            const addressId = harness.insertAddress(address);
            jwts.push(await harness.credential(address, addressId));
        }
        harness.begin(options.mode, USER_ID, options.extra);
        const signedInit = options.op === "bind-http" ? await initData(Number(USER_ID)) : undefined;
        const results = await Promise.all(jwts.map((jwt, index) => harness.call(
            index + 1,
            options.op,
            {
                userId: USER_ID,
                jwt,
                initData: signedInit,
            },
            env(options.max),
        )));
        harness.end();
        assertWithinCap({
            harness,
            userId: USER_ID,
            max: options.max,
            results,
            slots: Math.max(0, options.max - options.seeded),
            label: `${options.op} ${options.mode} seeded=${options.seeded} max=${options.max}`,
        });
    } finally {
        harness.close();
    }
}

test("sequential new-address calls stop at the default cap of five", async () => {
    const harness = new Harness();
    try {
        const results: CallResult[] = [];
        for (let index = 0; index < 6; index += 1) {
            results.push(await harness.call(
                1,
                "new-fn",
                { userId: USER_ID, address: `seq${index}@${DOMAIN}` },
                env(undefined),
            ));
        }
        assert.equal(results.filter((result) => result.ok).length, 5);
        assert.equal(results[5].ok, false);
        assert.match(results[5].error ?? "", /上限/);
        assert.equal(harness.listLength(USER_ID), 5);
        assert.equal(harness.pushTargets(USER_ID).length, 5);
        assert.equal(harness.addressRows().length, 5);
    } finally {
        harness.close();
    }
});

test("sequential binds stop when the stored list is already at the cap", async () => {
    const harness = new Harness();
    try {
        await harness.seed(USER_ID, 5);
        const addressId = harness.insertAddress(`extra@${DOMAIN}`);
        const jwt = await harness.credential(`extra@${DOMAIN}`, addressId);
        const result = await harness.call(
            1,
            "bind-fn",
            { userId: USER_ID, jwt },
            env(5),
        );
        assert.equal(result.ok, false);
        assert.equal(harness.pushTargets(USER_ID).length, 5);
        assert.equal(harness.listLength(USER_ID), 5);
    } finally {
        harness.close();
    }
});

test("overlapping new-address calls with one slot left do not pass the cap when the first reads see one snapshot", async () => {
    await raceNew({
        mode: "overlap",
        max: 5,
        seeded: 4,
        names: ["overlap-a", "overlap-b", "overlap-c"],
        op: "new-fn",
    });
});

test("overlapping new-address calls still do not pass the cap when every later read of the list stays stale", async () => {
    await raceNew({
        mode: "stale",
        max: 5,
        seeded: 4,
        names: ["stale-a", "stale-b", "stale-c"],
        op: "new-fn",
    });
});

test("six overlapping new-address calls from an empty list stay within the default cap", async () => {
    await raceNew({
        mode: "stale",
        max: undefined,
        seeded: 0,
        names: ["d0", "d1", "d2", "d3", "d4", "d5"],
        op: "new-fn",
    });
});

test("overlapping new-address calls at the cap create no address and no push key", async () => {
    await raceNew({
        mode: "stale",
        max: 5,
        seeded: 5,
        names: ["full-a", "full-b"],
        op: "new-fn",
    });
});

test("overlapping binds with one slot left do not register extra push targets", async () => {
    await raceBind({
        mode: "stale",
        max: 5,
        seeded: 4,
        extra: 3,
        op: "bind-fn",
    });
});

test("overlapping binds at the cap do not add push targets", async () => {
    await raceBind({
        mode: "stale",
        max: 5,
        seeded: 5,
        extra: 2,
        op: "bind-fn",
    });
});

test("mini app new-address requests that overlap stay within the cap", async () => {
    await raceNew({
        mode: "stale",
        max: 5,
        seeded: 4,
        names: ["http-a", "http-b"],
        op: "new-http",
    });
});

test("mini app bind requests that overlap stay within the cap", async () => {
    await raceBind({
        mode: "stale",
        max: 5,
        seeded: 4,
        extra: 2,
        op: "bind-http",
    });
});

test("bot new-address overlap on a strongly visible KV still cannot create a mailbox for every caller", async () => {
    await raceNew({
        mode: "overlap",
        max: 1,
        seeded: 0,
        names: ["one-a", "one-b"],
        op: "new-fn",
    });
});
