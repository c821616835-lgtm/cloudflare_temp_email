import { Context } from 'hono';
import { Jwt } from 'hono/utils/jwt'
import {
    generateRegistrationOptions,
    verifyRegistrationResponse,
    generateAuthenticationOptions,
    verifyAuthenticationResponse
} from '@simplewebauthn/server';

import { Passkey } from '../models';
import { PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/types';
import { isoBase64URL } from '@simplewebauthn/server/helpers';
import { getStringValue } from '../utils';

const CHALLENGE_KEY_PREFIX = "passkey_challenge:";
const CHALLENGE_TTL_SECONDS = 300;

type ChallengeRecord = {
    type: "register" | "authenticate";
    user_id?: number;
};

const getRelyingParty = (c: Context<HonoCustomType>): { rpID: string, origin: string } | null => {
    const frontendUrl = getStringValue(c.env.FRONTEND_URL);
    if (!frontendUrl) return null;
    try {
        const url = new URL(frontendUrl);
        return { rpID: url.hostname, origin: url.origin };
    } catch {
        return null;
    }
}

const createChallenge = async (
    c: Context<HonoCustomType>, record: ChallengeRecord
): Promise<Uint8Array> => {
    await c.env.DB.prepare(
        `DELETE FROM settings WHERE key LIKE ? AND created_at < datetime('now', ?)`
    ).bind(`${CHALLENGE_KEY_PREFIX}%`, `-${CHALLENGE_TTL_SECONDS} seconds`).run();
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    await c.env.DB.prepare(
        `INSERT INTO settings (key, value) VALUES (?, ?)`
    ).bind(
        `${CHALLENGE_KEY_PREFIX}${isoBase64URL.fromBuffer(challenge)}`,
        JSON.stringify(record)
    ).run();
    return challenge;
}

// Deletes the challenge in the same statement that reads it, so each challenge
// can be used by at most one ceremony.
const consumeChallenge = async (
    c: Context<HonoCustomType>, challenge: string
): Promise<ChallengeRecord | null> => {
    if (!challenge) return null;
    const row = await c.env.DB.prepare(
        `DELETE FROM settings WHERE key = ?`
        + ` RETURNING value, created_at >= datetime('now', ?) AS fresh`
    ).bind(
        `${CHALLENGE_KEY_PREFIX}${challenge}`, `-${CHALLENGE_TTL_SECONDS} seconds`
    ).first<{ value: string, fresh: number }>();
    if (!row || !row.fresh) return null;
    try {
        return JSON.parse(row.value) as ChallengeRecord;
    } catch {
        return null;
    }
}

export default {
    getPassKeys: async (c: Context<HonoCustomType>) => {
        const user = c.get("userPayload");
        const { results } = await c.env.DB.prepare(
            `SELECT passkey_name, passkey_id, created_at, updated_at FROM user_passkeys WHERE user_id = ?`
        ).bind(user.user_id).all<Record<string, string>>();
        return c.json(results);
    },
    renamePassKey: async (c: Context<HonoCustomType>) => {
        const user = c.get("userPayload");
        const { passkey_id, passkey_name } = await c.req.json();
        if (!passkey_name || passkey_name.length > 255) {
            return c.text("Invalid passkey name", 400);
        }
        const { success } = await c.env.DB.prepare(
            `UPDATE user_passkeys SET passkey_name = ? WHERE user_id = ? AND passkey_id = ?`
        ).bind(passkey_name, user.user_id, passkey_id).run();
        return c.json({ success });
    },
    deletePassKey: async (c: Context<HonoCustomType>) => {
        const user = c.get("userPayload");
        const { passkey_id } = c.req.param();
        const { success } = await c.env.DB.prepare(
            `DELETE FROM user_passkeys WHERE user_id = ? AND passkey_id = ?`
        ).bind(user.user_id, passkey_id).run();
        return c.json({ success });
    },
    registerRequest: async (c: Context<HonoCustomType>) => {
        const user = c.get("userPayload");
        const rp = getRelyingParty(c);
        if (!rp) {
            return c.text("Passkey requires FRONTEND_URL to be configured", 400);
        }
        const { results } = await c.env.DB.prepare(
            `SELECT passkey FROM user_passkeys WHERE user_id = ?`
        ).bind(user.user_id).all<Record<string, string>>();
        const excludeCredentials = results
            .map((record: any) => JSON.parse(record.passkey) as Passkey)
            .map((passkey: Passkey) => ({
                id: passkey.id,
                transports: passkey.transports,
            }));
        const challenge = await createChallenge(c, {
            type: "register",
            user_id: user.user_id,
        });
        // Use SimpleWebAuthn's handy function to create registration options.
        const options = await generateRegistrationOptions({
            rpName: c.env.TITLE || "Temp Mail",
            rpID: rp.rpID,
            userID: new TextEncoder().encode(user.user_id.toString()),
            userName: user.user_email,
            userDisplayName: user.user_email,
            attestationType: 'none',
            excludeCredentials: excludeCredentials,
            challenge: challenge,
        });

        return c.json(options);
    },
    registerResponse: async (c: Context<HonoCustomType>) => {
        const user = c.get("userPayload");
        const { credential, passkey_name } = await c.req.json();
        const rp = getRelyingParty(c);
        if (!rp) {
            return c.text("Passkey requires FRONTEND_URL to be configured", 400);
        }
        if (!user.iat) {
            return c.text("Registration failed", 400);
        }
        // Verify the registration response
        let verification;
        try {
            verification = await verifyRegistrationResponse({
                response: credential,
                expectedChallenge: async (challenge: string) => {
                    const record = await consumeChallenge(c, challenge);
                    return record?.type === "register" && record.user_id === user.user_id;
                },
                expectedOrigin: rp.origin,
                expectedRPID: rp.rpID,
                requireUserVerification: true,
            });
        } catch (e) {
            console.warn("Passkey registration failed", e);
            return c.text("Registration failed", 400);
        }
        const { verified, registrationInfo } = verification;

        if (!verified || !registrationInfo) {
            return c.text("Registration failed", 400);
        }

        const {
            credentialID, credentialPublicKey,
            counter, credentialDeviceType, credentialBackedUp,
        } = registrationInfo;

        // Base64URL encode ArrayBuffers.
        const base64PublicKey = isoBase64URL.fromBuffer(credentialPublicKey);

        const newPasskey: Passkey = {
            id: credentialID,
            publicKey: base64PublicKey,
            counter,
            deviceType: credentialDeviceType,
            backedUp: credentialBackedUp,
            transports: credential?.response?.transports,
        };

        // Only store the passkey if the user still exists and the token was issued
        // after the last password change, so a token from before a password reset
        // (or for a deleted user whose id was reused) cannot plant a new passkey.
        // The check is part of the insert so it cannot race a reset or deletion.
        const inserted = await c.env.DB.prepare(
            `INSERT INTO user_passkeys (user_id, passkey_name, passkey_id, passkey, counter)`
            + ` SELECT id, ?, ?, ?, ? FROM users`
            + ` WHERE id = ? AND CAST(strftime('%s', updated_at) AS INTEGER) <= ?`
            + ` RETURNING id`
        ).bind(
            passkey_name, credentialID, JSON.stringify(newPasskey), counter,
            user.user_id, user.iat
        ).first<{ id: number }>();
        if (!inserted) {
            return c.text("Registration failed, please login again", 401);
        }

        return c.json({ success: true });
    },
    authenticateRequest: async (c: Context<HonoCustomType>) => {
        const rp = getRelyingParty(c);
        if (!rp) {
            return c.text("Passkey requires FRONTEND_URL to be configured", 400);
        }
        const challenge = await createChallenge(c, { type: "authenticate" });
        const options: PublicKeyCredentialRequestOptionsJSON = await generateAuthenticationOptions({
            rpID: rp.rpID,
            challenge: challenge,
            allowCredentials: [],
        });
        return c.json(options);
    },
    authenticateResponse: async (c: Context<HonoCustomType>) => {
        const { credential } = await c.req.json();
        const rp = getRelyingParty(c);
        if (!rp) {
            return c.json("Passkey requires FRONTEND_URL to be configured", 400);
        }
        const passkey_id = credential?.id;
        if (!passkey_id) {
            return c.json("Invalid request", 400);
        }
        const { id: row_id, user_id, counter, passkey } = await c.env.DB.prepare(
            `SELECT id, user_id, counter, passkey FROM user_passkeys WHERE passkey_id = ?`
        ).bind(passkey_id).first<{
            id: number; counter: number; passkey: string; user_id: number;
        }>() || {};
        if (!passkey || !row_id) {
            return c.json("Passkey not found", 404);
        }
        const passkeyData = JSON.parse(passkey) as Passkey;
        // Verify the authentication response
        let verification;
        try {
            verification = await verifyAuthenticationResponse({
                response: credential,
                expectedChallenge: async (challenge: string) => {
                    const record = await consumeChallenge(c, challenge);
                    return record?.type === "authenticate";
                },
                expectedOrigin: rp.origin,
                expectedRPID: rp.rpID,
                authenticator: {
                    credentialID: passkeyData.id,
                    credentialPublicKey: isoBase64URL.toBuffer(passkeyData.publicKey),
                    counter: counter || passkeyData.counter,
                    transports: passkeyData.transports,
                },
                requireUserVerification: true,
            });
        } catch (e) {
            console.warn("Passkey authentication failed", e);
            return c.json("Authentication failed", 400);
        }
        const { verified, authenticationInfo } = verification;
        if (!verified) {
            return c.json("Authentication failed", 400);
        }

        // Update the counter and last-used time of the verified passkey; this
        // fails if the passkey was removed (password reset, user deletion)
        // while the ceremony was in flight.
        const updated = await c.env.DB.prepare(
            `UPDATE user_passkeys SET counter = ?, updated_at = datetime('now')`
            + ` WHERE id = ? AND user_id = ? RETURNING id`
        ).bind(
            authenticationInfo?.newCounter ?? counter ?? 0, row_id, user_id
        ).first<{ id: number }>();
        if (!updated) {
            return c.json("Passkey not found", 404);
        }

        // return jwt
        const { user_email } = await c.env.DB.prepare(
            `SELECT user_email FROM users WHERE id = ?`
        ).bind(user_id).first<{ user_email: string }>() || {};
        if (!user_email) {
            return c.json("User not found", 404);
        }
        // create jwt
        const jwt = await Jwt.sign({
            user_email: user_email,
            user_id: user_id,
            // 90 days expire in seconds
            exp: Math.floor(Date.now() / 1000) + 30 * 24 * 60 * 60,
            iat: Math.floor(Date.now() / 1000),
        }, c.env.JWT_SECRET, "HS256")
        return c.json({
            jwt: jwt
        })
    },
}
