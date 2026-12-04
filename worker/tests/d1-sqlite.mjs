import { DatabaseSync } from 'node:sqlite';

// Each prepare/bind/run is one autocommit statement, matching the D1 binding
// the worker calls (D1PreparedStatement.run / first). Statements from
// concurrent requests interleave at the awaits in the worker. meta.changes
// is the SQLite change count so a conditional UPDATE can be observed.
// D1Result.meta.changes: @cloudflare/workers-types index.d.ts D1Meta.

function meta(info) {
    const changes = info?.changes ?? 0;
    return {
        duration: 0,
        size_after: 0,
        rows_read: 0,
        rows_written: changes,
        last_row_id: Number(info?.lastInsertRowid ?? 0),
        changed_db: changes > 0,
        changes,
    };
}

class Statement {
    constructor(db, sql) {
        this.db = db;
        this.sql = sql;
        this.values = [];
    }

    bind(...values) {
        const next = new Statement(this.db, this.sql);
        next.values = values;
        return next;
    }

    #stmt() {
        return this.db.prepare(this.sql);
    }

    async first(colName) {
        const row = this.#stmt().get(...this.values);
        if (row == null) {
            return null;
        }
        if (colName === undefined) {
            return row;
        }
        const value = row[colName];
        return value === undefined ? null : value;
    }

    async run() {
        const info = this.#stmt().run(...this.values);
        return { success: true, meta: meta(info), results: [] };
    }

    async all() {
        const rows = this.#stmt().all(...this.values);
        return { success: true, meta: meta({ changes: 0, lastInsertRowid: 0 }), results: rows };
    }

    async raw() {
        const rows = this.#stmt().all(...this.values);
        return rows.map((row) => Object.values(row));
    }
}

export class SqliteD1 {
    constructor(sql) {
        this.sqlite = new DatabaseSync(':memory:');
        this.sqlite.exec('PRAGMA foreign_keys = ON;');
        this.sqlite.exec(sql);
    }

    prepare(query) {
        return new Statement(this.sqlite, query);
    }

    async batch(statements) {
        this.sqlite.exec('BEGIN IMMEDIATE');
        try {
            const results = [];
            for (const statement of statements) {
                results.push(await statement.run());
            }
            this.sqlite.exec('COMMIT');
            return results;
        } catch (error) {
            this.sqlite.exec('ROLLBACK');
            throw error;
        }
    }

    async exec(query) {
        this.sqlite.exec(query);
        return { count: 0, duration: 0 };
    }

    close() {
        this.sqlite.close();
    }
}

export class MemoryKv {
    constructor() {
        this.store = new Map();
    }

    async get(key) {
        return this.store.has(key) ? this.store.get(key) : null;
    }

    async put(key, value) {
        this.store.set(key, value);
    }

    async delete(key) {
        this.store.delete(key);
    }
}
