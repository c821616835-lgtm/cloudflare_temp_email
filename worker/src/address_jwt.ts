import { Context } from 'hono';
import { Jwt } from 'hono/utils/jwt';

type AddressRow = {
    id: number | string;
    name: string;
    password?: string | null;
};

// Mailbox tokens carry a keyed fingerprint of the address password column,
// so any password change or reset invalidates every token signed before it.
// Tokens for addresses that never had a password carry no fingerprint.
const passwordFingerprint = async (
    c: Context<HonoCustomType>, row: AddressRow
): Promise<string | undefined> => {
    if (row.password === null || row.password === undefined || row.password === "") {
        return undefined;
    }
    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey(
        "raw", encoder.encode(c.env.JWT_SECRET),
        { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
    );
    const mac = await crypto.subtle.sign(
        "HMAC", key, encoder.encode(`address-password:${row.id}:${row.password}`)
    );
    return Array.from(new Uint8Array(mac))
        .map((byte) => byte.toString(16).padStart(2, "0"))
        .join("")
        .slice(0, 32);
}

const timingSafeEqual = (a: string, b: string): boolean => {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
}

export const signAddressJwt = async (
    c: Context<HonoCustomType>, row: AddressRow
): Promise<string> => {
    const pwv = await passwordFingerprint(c, row);
    return await Jwt.sign({
        address: row.name,
        address_id: row.id,
        ...(pwv ? { pwv } : {}),
    }, c.env.JWT_SECRET, "HS256");
}

export const signAddressJwtById = async (
    c: Context<HonoCustomType>, addressId: number | string
): Promise<string | null> => {
    const row = await c.env.DB.prepare(
        `SELECT id, name, password FROM address WHERE id = ?`
    ).bind(addressId).first<AddressRow>();
    if (!row) return null;
    return await signAddressJwt(c, row);
}

/**
 * Verify a mailbox token against the current address row.
 * Returns the address bound to the token, or null when the signature is bad,
 * the address no longer exists, or the password changed after it was signed.
 */
export const verifyAddressJwt = async (
    c: Context<HonoCustomType>, token: string | null | undefined
): Promise<JwtPayload | null> => {
    if (!token || typeof token !== "string") return null;
    let payload: Record<string, unknown>;
    try {
        payload = await Jwt.verify(token, c.env.JWT_SECRET, "HS256");
    } catch {
        return null;
    }
    const { address, address_id, pwv } = payload;
    if (typeof address !== "string" || !address) return null;
    const row = address_id
        ? await c.env.DB.prepare(
            `SELECT id, name, password FROM address WHERE id = ?`
        ).bind(address_id).first<AddressRow>()
        : await c.env.DB.prepare(
            `SELECT id, name, password FROM address WHERE name = ?`
        ).bind(address).first<AddressRow>();
    if (!row || row.name !== address) return null;
    const expected = await passwordFingerprint(c, row);
    const actual = typeof pwv === "string" ? pwv : undefined;
    if (expected === undefined || actual === undefined) {
        if (expected !== actual) return null;
    } else if (!timingSafeEqual(expected, actual)) {
        return null;
    }
    return { address: row.name, address_id: row.id as number };
}

export const getBearerToken = (c: Context<HonoCustomType>): string | null => {
    const header = c.req.raw.headers.get("Authorization");
    if (!header) return null;
    const parts = header.trim().split(/\s+/);
    if (parts.length !== 2 || parts[0].toLowerCase() !== "bearer") return null;
    return parts[1];
}
