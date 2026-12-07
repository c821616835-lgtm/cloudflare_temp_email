import { Context } from 'hono';
import { Jwt } from 'hono/utils/jwt'

import { CONSTANTS } from '../constants';

const USER_TOKEN_TTL = 30 * 24 * 60 * 60;
const USER_ACCESS_TOKEN_TTL = 60 * 60;

export type UserCredential = {
    user_id: number
    user_email: string
    password: string
    user_credential: string
}

type UserCredentialRow = {
    id: number
    user_email: string
    password: string
    created_at: string | null
    nonce: string | null
}

const USER_CREDENTIAL_SELECT = `SELECT u.id AS id, u.user_email AS user_email,`
    + ` u.password AS password, u.created_at AS created_at, s.value AS nonce`
    + ` FROM users u LEFT JOIN settings s ON s.key = '${CONSTANTS.USER_CREDENTIAL_NONCE_KEY_PREFIX}' || u.id`;

const nonceKey = (user_id: number | string): string => {
    return `${CONSTANTS.USER_CREDENTIAL_NONCE_KEY_PREFIX}${user_id}`;
}

const toBase64Url = (buffer: ArrayBuffer): string => {
    let binary = "";
    for (const byte of new Uint8Array(buffer)) {
        binary += String.fromCharCode(byte);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// Any change to the password, the revocation nonce, or the row itself
// (delete and re-create under a reused id) changes this value.
const deriveUserCredential = async (
    c: Context<HonoCustomType>, row: UserCredentialRow
): Promise<UserCredential> => {
    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey(
        "raw", encoder.encode(c.env.JWT_SECRET),
        { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
    );
    const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(JSON.stringify([
        "user_credential", row.id, row.user_email, row.created_at, row.password, row.nonce || "",
    ])));
    return {
        user_id: row.id,
        user_email: row.user_email,
        password: row.password,
        user_credential: toBase64Url(signature),
    };
}

export const getUserCredentialById = async (
    c: Context<HonoCustomType>, user_id: number
): Promise<UserCredential | null> => {
    const row = await c.env.DB.prepare(
        `${USER_CREDENTIAL_SELECT} WHERE u.id = ?`
    ).bind(user_id).first<UserCredentialRow>();
    return row ? await deriveUserCredential(c, row) : null;
}

export const getUserCredentialByEmail = async (
    c: Context<HonoCustomType>, user_email: string
): Promise<UserCredential | null> => {
    const row = await c.env.DB.prepare(
        `${USER_CREDENTIAL_SELECT} WHERE u.user_email = ?`
    ).bind(user_email).first<UserCredentialRow>();
    return row ? await deriveUserCredential(c, row) : null;
}

export const isUserCredentialValid = async (
    c: Context<HonoCustomType>, payload: Record<string, unknown>
): Promise<boolean> => {
    const { user_id, user_email, user_credential } = payload;
    if (typeof user_id !== "number" || !Number.isSafeInteger(user_id)) return false;
    if (typeof user_credential !== "string" || !user_credential) return false;
    const current = await getUserCredentialById(c, user_id);
    if (!current) return false;
    return current.user_email === user_email
        && current.user_credential === user_credential;
}

type UserTokenIdentity = Pick<UserCredential, "user_id" | "user_email" | "user_credential">;

export const signUserToken = async (
    c: Context<HonoCustomType>, identity: UserTokenIdentity
): Promise<string> => {
    const now = Math.floor(Date.now() / 1000);
    return await Jwt.sign({
        user_email: identity.user_email,
        user_id: identity.user_id,
        user_credential: identity.user_credential,
        exp: now + USER_TOKEN_TTL,
        iat: now,
    }, c.env.JWT_SECRET, "HS256");
}

export const signUserAccessToken = async (
    c: Context<HonoCustomType>, identity: UserTokenIdentity, user_role: string
): Promise<string> => {
    const now = Math.floor(Date.now() / 1000);
    return await Jwt.sign({
        user_email: identity.user_email,
        user_id: identity.user_id,
        user_credential: identity.user_credential,
        user_role: user_role,
        iat: now,
        exp: now + USER_ACCESS_TOKEN_TTL,
    }, c.env.JWT_SECRET, "HS256");
}

// Invalidates every user token and user access token issued for this user.
export const revokeUserTokens = async (
    c: Context<HonoCustomType>, user_id: number | string
): Promise<void> => {
    const nonce = crypto.randomUUID();
    await c.env.DB.prepare(
        `INSERT INTO settings (key, value) VALUES (?, ?)`
        + ` ON CONFLICT(key) DO UPDATE SET value = ?, updated_at = datetime('now')`
    ).bind(nonceKey(user_id), nonce, nonce).run();
}
