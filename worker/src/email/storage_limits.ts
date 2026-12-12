import { getIntValue } from "../utils";

const MIB = 1024 * 1024;

export type InboundMailLimits = {
    maxMessageBytes: number,
    maxMessagesPerAddress: number,
    maxBytesPerAddress: number,
    maxMessagesPerSender: number,
    maxBytesPerSender: number,
    maxTotalBytes: number,
};

const positiveIntOr = (value: unknown, defaultValue: number): number => {
    const parsed = getIntValue(value, defaultValue);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : defaultValue;
};

export const getInboundMailLimits = (env: Bindings): InboundMailLimits => ({
    maxMessageBytes: positiveIntOr(env.INBOUND_MAX_MESSAGE_BYTES, 2 * MIB),
    maxMessagesPerAddress: positiveIntOr(env.INBOUND_MAX_MESSAGES_PER_ADDRESS, 100),
    maxBytesPerAddress: positiveIntOr(env.INBOUND_MAX_BYTES_PER_ADDRESS, 8 * MIB),
    maxMessagesPerSender: positiveIntOr(env.INBOUND_MAX_MESSAGES_PER_SENDER, 100),
    maxBytesPerSender: positiveIntOr(env.INBOUND_MAX_BYTES_PER_SENDER, 8 * MIB),
    maxTotalBytes: positiveIntOr(env.INBOUND_MAX_TOTAL_BYTES, 64 * MIB),
});

export const rawByteLength = (raw: string): number => new TextEncoder().encode(raw).length;

/**
 * Inserts the message only if every storage limit still holds once it is
 * stored. The limits are evaluated inside the INSERT itself so concurrent
 * deliveries cannot both pass a separate check and then both insert.
 * Returns false when a limit would be exceeded.
 */
export const insertRawMailWithinLimits = async (
    db: D1Database,
    limits: InboundMailLimits,
    source: string,
    address: string,
    raw: string,
    messageId: string | null,
): Promise<boolean> => {
    const size = rawByteLength(raw);
    if (size > limits.maxMessageBytes) {
        return false;
    }
    const result = await db.prepare(
        `INSERT INTO raw_mails (source, address, raw, message_id)`
        + ` SELECT ?, ?, ?, ?`
        + ` WHERE (SELECT COUNT(*) FROM raw_mails WHERE address = ?) < ?`
        + ` AND (SELECT COALESCE(SUM(LENGTH(CAST(raw AS BLOB))), 0) FROM raw_mails WHERE address = ?) + ? <= ?`
        + ` AND (SELECT COUNT(*) FROM raw_mails WHERE source = ?) < ?`
        + ` AND (SELECT COALESCE(SUM(LENGTH(CAST(raw AS BLOB))), 0) FROM raw_mails WHERE source = ?) + ? <= ?`
        + ` AND (SELECT COALESCE(SUM(LENGTH(CAST(raw AS BLOB))), 0) FROM raw_mails) + ? <= ?`
    ).bind(
        source, address, raw, messageId,
        address, limits.maxMessagesPerAddress,
        address, size, limits.maxBytesPerAddress,
        source, limits.maxMessagesPerSender,
        source, size, limits.maxBytesPerSender,
        size, limits.maxTotalBytes,
    ).run();
    if (!result.success) {
        throw new Error(`Failed save message from ${source} to ${address}`);
    }
    return (result.meta?.changes ?? 0) === 1;
};
