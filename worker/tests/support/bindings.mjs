import fs from "node:fs";
import { DatabaseSync } from "node:sqlite";

const SCHEMA_SQL = fs.readFileSync(new URL("../../../db/schema.sql", import.meta.url), "utf8");

/**
 * D1 prepared-statement surface used by the worker.
 * SQL runs on SQLite. success is true when the statement does not throw,
 * matching miniflare's D1 worker (query result success: true unless D1Error).
 * first(column) returns that column, matching the workers D1PreparedStatement type.
 */
export function createD1Database() {
    const sqlite = new DatabaseSync(":memory:");
    sqlite.exec(SCHEMA_SQL);
    return {
        sqlite,
        prepare(sql) {
            const statement = {
                params: [],
                bind(...values) {
                    statement.params = values;
                    return statement;
                },
                async run() {
                    sqlite.prepare(sql).run(...statement.params);
                    return { success: true, meta: {}, results: [] };
                },
                async first(column) {
                    const row = sqlite.prepare(sql).get(...statement.params);
                    if (row == null) {
                        return null;
                    }
                    if (typeof column === "string") {
                        return row[column] ?? null;
                    }
                    return row;
                },
                async all() {
                    const results = sqlite.prepare(sql).all(...statement.params);
                    return { success: true, meta: {}, results };
                },
            };
            return statement;
        },
    };
}

/**
 * KV get/put used by verification codes.
 * expirationTtl is honored with a clock the test can advance, so a code can
 * expire without waiting. Values are stored as written.
 */
export function createKv() {
    const store = new Map();
    let clockMs = Date.now();
    return {
        advanceSeconds(seconds) {
            clockMs += seconds * 1000;
        },
        async get(key) {
            const entry = store.get(key);
            if (!entry) {
                return null;
            }
            if (entry.expiresAtMs != null && clockMs >= entry.expiresAtMs) {
                store.delete(key);
                return null;
            }
            return entry.value;
        },
        async put(key, value, options) {
            const ttl = options?.expirationTtl;
            const expiresAtMs = typeof ttl === "number" ? clockMs + ttl * 1000 : null;
            store.set(key, { value: String(value), expiresAtMs });
        },
        async delete(key) {
            store.delete(key);
        },
    };
}

export function createEnv(d1, kv, options = {}) {
    const sentMessages = [];
    const env = {
        DB: d1,
        KV: kv,
        JWT_SECRET: "placeholder-jwt-secret",
        DOMAINS: ["example.com"],
        DEFAULT_LANG: "en",
        SEND_MAIL: {
            async send(message) {
                sentMessages.push(message);
            },
        },
        sentMessages,
    };
    if (options.rateLimiter) {
        env.RATE_LIMITER = options.rateLimiter;
    }
    if (options.turnstile) {
        env.CF_TURNSTILE_SITE_KEY = "placeholder-turnstile-site-key";
        env.CF_TURNSTILE_SECRET_KEY = "placeholder-turnstile-secret-key";
    }
    return env;
}

export function seedRegistrationSettings(sqlite, recipients) {
    const put = sqlite.prepare(
        `INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)`
    );
    put.run("user_settings", JSON.stringify({
        enable: true,
        enableMailVerify: true,
        verifyMailSender: "verify@example.com",
        enableMailAllowList: false,
        maxAddressCount: 5,
    }));
    put.run("verified_address_list", JSON.stringify(recipients));
    put.run("no_limit_send_address_list", JSON.stringify(["verify@example.com"]));
}
