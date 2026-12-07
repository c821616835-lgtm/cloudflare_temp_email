/**
 * Stand-in for the Workers KV binding this worker calls (`KVNamespace.get` /
 * `KVNamespace.put` in `@cloudflare/workers-types` 4.20251014.0).
 *
 * Built from that type and from the Workers KV contract:
 * - get and put are separate operations. There is no atomic increment and no
 *   conditional write on `KVNamespacePutOptions`.
 * - Reads are cached (default cacheTtl 60 seconds), including negative
 *   lookups. A read that is already in flight does not observe a put that
 *   has not completed. https://developers.cloudflare.com/kv/concepts/how-kv-works/
 * - Concurrent puts to one key overwrite each other. A second put to the same
 *   key within one second fails with "KV PUT failed: 429 Too Many Requests".
 *   https://developers.cloudflare.com/kv/api/write-key-value-pairs/
 * - KV is not a transaction. Same-location visibility of a write is not
 *   guaranteed. https://developers.cloudflare.com/kv/concepts/how-kv-works/
 */

export type KvGetResult = { value: string | null };

export class PlatformKv {
    /** When false, put does not refresh the cached read (stale for cacheTtl). */
    invalidateCacheOnPut: boolean;
    readonly cacheTtlMs = 60_000;
    readonly writeIntervalMs = 1_000;

    private central = new Map<string, string>();
    private cache = new Map<string, { value: string | null; exp: number }>();
    private lastWriteMs = new Map<string, number>();
    private cohort: {
        values: Map<string, string | null>;
        waiters: Array<() => void>;
        timer: ReturnType<typeof setTimeout>;
    } | null = null;

    constructor(options?: { invalidateCacheOnPut?: boolean }) {
        this.invalidateCacheOnPut = options?.invalidateCacheOnPut !== false;
    }

    private visible(key: string): string | null {
        const now = Date.now();
        const hit = this.cache.get(key);
        if (hit && hit.exp > now) {
            return hit.value;
        }
        const value = this.central.has(key) ? this.central.get(key)! : null;
        this.cache.set(key, { value, exp: now + this.cacheTtlMs });
        return value;
    }

    /**
     * Parallel gets that arrive while a read cohort is open share one snapshot.
     * That is the in-flight read: put cannot change a get that has already been
     * served from cache / central storage.
     */
    async get(key: string): Promise<string | null> {
        if (!this.cohort) {
            this.cohort = {
                values: new Map(),
                waiters: [],
                timer: setTimeout(() => this.flushCohort(), 40),
            };
        } else {
            clearTimeout(this.cohort.timer);
            this.cohort.timer = setTimeout(() => this.flushCohort(), 40);
        }
        if (!this.cohort.values.has(key)) {
            this.cohort.values.set(key, this.visible(key));
        }
        const value = this.cohort.values.get(key)!;
        await new Promise<void>((resolve) => {
            this.cohort!.waiters.push(resolve);
        });
        return value;
    }

    async put(key: string, value: string): Promise<void> {
        const now = Date.now();
        const previous = this.lastWriteMs.get(key) ?? 0;
        if (now - previous < this.writeIntervalMs) {
            throw new Error("KV PUT failed: 429 Too Many Requests");
        }
        this.lastWriteMs.set(key, now);
        const stored = String(value);
        this.central.set(key, stored);
        if (this.invalidateCacheOnPut) {
            this.cache.set(key, { value: stored, exp: now + this.cacheTtlMs });
        }
    }

    private flushCohort(): void {
        const current = this.cohort;
        this.cohort = null;
        if (!current) return;
        for (const resolve of current.waiters) resolve();
    }
}
