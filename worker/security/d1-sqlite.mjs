// D1 stand-in backed by Node's SQLite (node:sqlite), matching the binding this
// worker actually ships:
// - workerd 1.20251011.0 src/cloudflare/internal/d1-api.ts
//   run()/first()/all() each send one SQL statement in one request.
//   batch() sends every statement in one request.
//   exec() splits on newlines and sends every line in one request.
// - miniflare 4.20251011.1 dist/src/workers/d1/database.worker.js
//   queryExecute wraps the statements from that one request in transactionSync,
//   so one request commits or rolls back together.
// Separate run() calls are therefore separate commits. A batch() or exec() is one.

import { AsyncLocalStorage } from 'node:async_hooks';
import { DatabaseSync } from 'node:sqlite';

const SESSION = new AsyncLocalStorage();

function plainRow(row) {
    if (!row) return undefined;
    return { ...row };
}

function transformParam(value) {
    const kind = typeof value;
    if (kind === 'number' || kind === 'string') return value;
    if (kind === 'boolean') return value ? 1 : 0;
    if (value == null) return null;
    throw new Error(`D1_TYPE_ERROR: Type '${kind}' not supported`);
}

function metaFrom(info, rowsRead) {
    return {
        served_by: 'test-sqlite',
        duration: 0,
        changes: info?.changes ?? 0,
        last_row_id: Number(info?.lastInsertRowid ?? 0),
        changed_db: (info?.changes ?? 0) > 0,
        size_after: 0,
        rows_read: rowsRead,
        rows_written: info?.changes ?? 0,
    };
}

function openConnection(file) {
    const db = new DatabaseSync(file, { timeout: 0 });
    db.exec('PRAGMA journal_mode = WAL');
    db.exec('PRAGMA busy_timeout = 0');
    return db;
}

export function createD1Harness(file) {
    const owner = openConnection(file);
    const attacker = openConnection(file);
    const state = {
        watchName: null,
        onGap: null,
        probing: false,
        gapAttempts: 0,
    };

    function connection() {
        return SESSION.getStore() === 'attacker' ? attacker : owner;
    }

    async function probeIfNameCommittedFree() {
        if (SESSION.getStore() === 'attacker') return;
        if (!state.watchName || !state.onGap || state.probing) return;
        const visible = attacker.prepare(
            'SELECT id FROM address WHERE name = ?'
        ).get(state.watchName);
        if (visible) return;
        state.probing = true;
        state.gapAttempts += 1;
        try {
            await SESSION.run('attacker', () => state.onGap());
        } finally {
            state.probing = false;
        }
    }

    function query(db, sql, params) {
        const stmt = db.prepare(sql);
        const rows = stmt.all(...params).map(plainRow);
        return {
            success: true,
            results: rows,
            meta: metaFrom({ changes: 0, lastInsertRowid: 0 }, rows.length),
        };
    }

    function execute(db, sql, params) {
        const upper = sql.trim().toUpperCase();
        const isRead = upper.startsWith('SELECT') || upper.startsWith('WITH');
        if (isRead) return query(db, sql, params);
        const stmt = db.prepare(sql);
        const info = stmt.run(...params);
        return {
            success: true,
            results: [],
            meta: metaFrom(info, 0),
        };
    }

    function runInTransaction(db, statements) {
        db.exec('BEGIN IMMEDIATE');
        try {
            const results = [];
            for (const statement of statements) {
                results.push(execute(db, statement.sql, statement.params));
            }
            db.exec('COMMIT');
            return results;
        } catch (error) {
            try {
                db.exec('ROLLBACK');
            } catch {
                // The transaction may already be closed if COMMIT failed.
            }
            throw error;
        }
    }

    class Statement {
        constructor(sql, params) {
            this.sql = sql;
            this.params = params;
        }

        bind(...values) {
            return new Statement(this.sql, values.map(transformParam));
        }

        async run() {
            const db = connection();
            const result = execute(db, this.sql, this.params);
            await probeIfNameCommittedFree();
            return result;
        }

        async all() {
            const db = connection();
            const result = query(db, this.sql, this.params);
            await probeIfNameCommittedFree();
            return result;
        }

        async first(column) {
            const db = connection();
            const result = query(db, this.sql, this.params);
            await probeIfNameCommittedFree();
            const row = result.results[0];
            if (!row) return null;
            if (column === undefined) return row;
            if (row[column] === undefined) {
                throw new Error(`D1_COLUMN_NOTFOUND: Column not found (${column})`);
            }
            return row[column];
        }
    }

    const database = {
        prepare(sql) {
            return new Statement(sql, []);
        },
        async batch(statements) {
            const db = connection();
            const results = runInTransaction(db, statements);
            await probeIfNameCommittedFree();
            return results;
        },
        async exec(script) {
            const lines = script.trim().split('\n').map((line) => line.trim()).filter((line) => {
                const stripped = line.replace(/^\s+--.*/gm, '').trim();
                return stripped.length > 0;
            });
            const db = connection();
            const started = Date.now();
            runInTransaction(db, lines.map((sql) => ({ sql, params: [] })));
            await probeIfNameCommittedFree();
            return { count: lines.length, duration: Date.now() - started };
        },
    };

    return {
        db: database,
        session: SESSION,
        state,
        owner,
        attacker,
    };
}
