import { Context } from "hono";

type DailyCapRecord = {
    day: string
    count: number
}

const COUNT_KEY = "count";

const today = (): string => new Date().toISOString().slice(0, 10);

/**
 * Per-IP daily request counter. One object per IP (idFromName(ip)), so every
 * request for an IP is handled by the same single-threaded instance; the
 * input gate keeps the read and the increment below from interleaving with
 * another request, which makes check-and-increment atomic.
 */
export class DailyCap {
    state: DurableObjectState

    constructor(state: DurableObjectState, _env: unknown) {
        this.state = state;
    }

    async fetch(request: Request): Promise<Response> {
        const { limit } = await request.json<{ limit: number }>();
        if (!Number.isInteger(limit) || limit < 0) {
            return Response.json({ allowed: false }, { status: 400 });
        }
        const day = today();
        const record = await this.state.storage.get<DailyCapRecord>(COUNT_KEY);
        const count = record?.day === day ? record.count : 0;
        if (count >= limit) {
            return Response.json({ allowed: false, count });
        }
        await this.state.storage.put<DailyCapRecord>(COUNT_KEY, { day, count: count + 1 });
        return Response.json({ allowed: true, count: count + 1 });
    }
}

/**
 * Consume one request from the daily cap of `ip`.
 * Returns true only when the durable object confirmed the increment, false
 * when the cap is reached, and throws when the counter could not be updated.
 */
export const consumeDailyCap = async (
    c: Context<HonoCustomType>, ip: string, limit: number
): Promise<boolean> => {
    const namespace = c.env.DAILY_CAP;
    if (!namespace) throw new Error("DAILY_CAP durable object binding is not configured");
    const stub = namespace.get(namespace.idFromName(ip));
    const res = await stub.fetch("https://daily-cap/consume", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ limit }),
    });
    if (!res.ok) throw new Error(`DAILY_CAP returned status ${res.status}`);
    const { allowed } = await res.json<{ allowed?: boolean }>();
    return allowed === true;
}
