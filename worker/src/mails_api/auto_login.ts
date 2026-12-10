import { Context } from 'hono';
import { Jwt } from 'hono/utils/jwt';

import i18n from '../i18n';

const AUTO_LOGIN_CODE_TTL_SECONDS = 300;
const AUTO_LOGIN_PURPOSE = "auto_login";
const AUTO_LOGIN_USED_KV_PREFIX = "auto_login_used";

// A separate signing key keeps login codes from being accepted as mailbox credentials by the /api/* jwt middleware.
const getCodeSecret = (c: Context<HonoCustomType>) => `${c.env.JWT_SECRET}:${AUTO_LOGIN_PURPOSE}`;

export default {
    createCode: async (c: Context<HonoCustomType>) => {
        const { address, address_id } = c.get("jwtPayload");
        const lang = c.get("lang") || c.env.DEFAULT_LANG;
        const msgs = i18n.getMessages(lang);
        if (!address || !address_id) {
            return c.text(msgs.InvalidAddressTokenMsg, 400);
        }
        const exp = Math.floor(Date.now() / 1000) + AUTO_LOGIN_CODE_TTL_SECONDS;
        const code = await Jwt.sign({
            purpose: AUTO_LOGIN_PURPOSE,
            address,
            address_id,
            jti: crypto.randomUUID(),
            exp,
        }, getCodeSecret(c), "HS256");
        return c.json({ code, expires_in: AUTO_LOGIN_CODE_TTL_SECONDS });
    },

    redeemCode: async (c: Context<HonoCustomType>) => {
        const { code } = await c.req.json();
        const lang = c.get("lang") || c.env.DEFAULT_LANG;
        const msgs = i18n.getMessages(lang);
        if (!code || typeof code !== "string") {
            return c.text(msgs.InvalidAddressCredentialMsg, 401);
        }
        let payload;
        try {
            payload = await Jwt.verify(code, getCodeSecret(c), "HS256");
        } catch (e) {
            return c.text(msgs.InvalidAddressCredentialMsg, 401);
        }
        const { purpose, address, address_id, jti, exp } = payload as {
            purpose?: string, address?: string, address_id?: number, jti?: string, exp?: number
        };
        if (purpose !== AUTO_LOGIN_PURPOSE || !address || !address_id || !jti || !exp) {
            return c.text(msgs.InvalidAddressCredentialMsg, 401);
        }
        if (c.env.KV) {
            const usedKey = `${AUTO_LOGIN_USED_KV_PREFIX}:${jti}`;
            if (await c.env.KV.get(usedKey)) {
                return c.text(msgs.InvalidAddressCredentialMsg, 401);
            }
            const remaining = exp - Math.floor(Date.now() / 1000);
            await c.env.KV.put(usedKey, "1", { expirationTtl: Math.max(60, remaining + 60) });
        }
        const exists = await c.env.DB.prepare(
            `SELECT id FROM address WHERE id = ? AND name = ?`
        ).bind(address_id, address).first<number>("id");
        if (!exists) {
            return c.text(msgs.InvalidAddressCredentialMsg, 401);
        }
        const jwt = await Jwt.sign({
            address,
            address_id,
        }, c.env.JWT_SECRET, "HS256");
        return c.json({ jwt });
    },
}
