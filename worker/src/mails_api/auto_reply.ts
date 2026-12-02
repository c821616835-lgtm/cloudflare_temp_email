import { Context } from "hono";
import { getBooleanValue } from "../utils";
import { ADDRESS_BOUND_SQL, isAddressBound, rejectAddressCredential } from "../common";


export default {
    getAutoReply: async (c: Context<HonoCustomType>) => {
        if (!getBooleanValue(c.env.ENABLE_AUTO_REPLY)) {
            return c.text("Auto reply is disabled", 403)
        }
        const { address, address_id } = c.get("jwtPayload")
        const results = await c.env.DB.prepare(
            `SELECT * FROM auto_reply_mails where address = ? AND ${ADDRESS_BOUND_SQL}`
        ).bind(address, address_id, address).first();
        if (!await isAddressBound(c, address, address_id)) {
            return rejectAddressCredential(c);
        }
        if (!results) {
            return c.json({});
        }
        return c.json({
            subject: results.subject,
            message: results.message,
            enabled: results.enabled == 1,
            source_prefix: results.source_prefix,
            name: results.name,
        })
    },
    saveAutoReply: async (c: Context<HonoCustomType>) => {
        if (!getBooleanValue(c.env.ENABLE_AUTO_REPLY)) {
            return c.text("Auto reply is disabled", 403)
        }
        const { address, address_id } = c.get("jwtPayload");
        const { auto_reply } = await c.req.json();
        const { name, subject, source_prefix, message, enabled } = auto_reply;
        if ((!subject || !message) && enabled) {
            return c.text("Invalid subject or message", 400)
        }
        else if (subject.length > 255 || message.length > 255) {
            return c.text("Subject or message too long", 400)
        }
        const { success, meta } = await c.env.DB.prepare(
            `INSERT OR REPLACE INTO auto_reply_mails`
            + ` (name, address, source_prefix, subject, message, enabled)`
            + ` SELECT ?, ?, ?, ?, ?, ? WHERE ${ADDRESS_BOUND_SQL}`
        ).bind(
            name || '', address, source_prefix || '',
            subject || '', message || '', enabled ? 1 : 0,
            address_id, address
        ).run();
        if (!success) {
            return c.text("Failed to auto_reply settings", 500)
        }
        if (!meta?.changes) {
            return rejectAddressCredential(c);
        }
        return c.json({
            success: success
        })
    }
}
