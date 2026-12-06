import { Context } from 'hono';
import { Jwt } from 'hono/utils/jwt'

import { UserSettings, RoleAddressConfig } from "../models";
import { getJsonSetting } from "../utils"
import { CONSTANTS } from "../constants";
import { unbindTelegramByAddress } from '../telegram_api/common';
import i18n from '../i18n';
import { updateAddressUpdatedAt, commonGetUserRole } from '../common';

const getMaxAddressCount = async (
    c: Context<HonoCustomType>,
    userRole: string | null | undefined,
    settings: UserSettings
): Promise<number> => {
    if (!userRole) return settings.maxAddressCount;
    const roleConfigs = await getJsonSetting<RoleAddressConfig>(c, CONSTANTS.ROLE_ADDRESS_CONFIG_KEY);
    if (!roleConfigs) return settings.maxAddressCount;
    const roleMaxCount = roleConfigs[userRole]?.maxAddressCount;
    if (typeof roleMaxCount !== 'number') return settings.maxAddressCount;
    if (roleMaxCount <= 0) return settings.maxAddressCount;
    return roleMaxCount;
};

const UserBindAddressModule = {
    bind: async (c: Context<HonoCustomType>) => {
        const { user_id } = c.get("userPayload");
        const { address_id } = c.get("jwtPayload");
        return await UserBindAddressModule.bindByID(c, user_id, address_id)
    },
    bindByID: async (
        c: Context<HonoCustomType>,
        user_id: number | string, address_id: number | string
    ) => {
        if (!address_id || !user_id) {
            return c.text("No address or user token", 400)
        }
        // check if address exists
        const db_address_id = await c.env.DB.prepare(
            `SELECT id FROM address where id = ?`
        ).bind(address_id).first("id");
        if (!db_address_id) {
            return c.text("Address not found", 400)
        }
        // check if user exists
        const db_user_id = await c.env.DB.prepare(
            `SELECT id FROM users where id = ?`
        ).bind(user_id).first("id");
        if (!db_user_id) {
            return c.text("User not found", 400)
        }
        // check if binded
        const db_user_address_id = await c.env.DB.prepare(
            `SELECT user_id FROM users_address where user_id = ? and address_id = ?`
        ).bind(user_id, address_id).first("user_id");
        if (db_user_address_id) return c.json({ success: true })
        // check if binded address count
        const value = await getJsonSetting(c, CONSTANTS.USER_SETTINGS_KEY);
        const settings = new UserSettings(value);
        // get user role
        const userRole = c.get("userRolePayload");
        // check role-based max address count first, fallback to global settings
        const maxAddressCount = await getMaxAddressCount(c, userRole, settings);
        // bind, the cap must be checked in the same statement as the insert
        // so concurrent binds cannot all observe a count under the cap
        try {
            const { success, meta } = await c.env.DB.prepare(
                `INSERT INTO users_address (user_id, address_id)`
                + ` SELECT ?, ?`
                + ` WHERE ? <= 0`
                + ` OR (SELECT COUNT(*) FROM users_address WHERE user_id = ?) < ?`
            ).bind(
                user_id, address_id,
                maxAddressCount, user_id, maxAddressCount
            ).run();
            if (!success) {
                return c.text("Failed to bind", 500)
            }
            if (!meta?.changes) {
                return c.text("Max address count reached", 400)
            }
        } catch (e) {
            const error = e as Error;
            if (error.message && error.message.includes("UNIQUE")) {
                return c.text("Address already binded, please unbind first", 400)
            }
            return c.text("Failed to bind", 500)
        }
        return c.json({ success: true })
    },
    unbind: async (c: Context<HonoCustomType>) => {
        const { user_id } = c.get("userPayload");
        const { address_id } = await c.req.json();
        if (!address_id || !user_id) {
            return c.text("Invalid address or user token", 400)
        }
        // check if address exists
        const db_address_id = await c.env.DB.prepare(
            `SELECT id FROM address where id = ?`
        ).bind(address_id).first("id");
        if (!db_address_id) {
            return c.text("Address not found", 400)
        }
        // check if user exists
        const db_user_id = await c.env.DB.prepare(
            `SELECT id FROM users where id = ?`
        ).bind(user_id).first("id");
        if (!db_user_id) {
            return c.text("User not found", 400)
        }
        // unbind
        try {
            const { success } = await c.env.DB.prepare(
                `DELETE FROM users_address where user_id = ? and address_id = ?`
            ).bind(user_id, address_id).run();
            if (!success) {
                return c.text("Failed to unbind", 500)
            }
        } catch (e) {
            return c.text("Failed to unbind", 500)
        }
        return c.json({ success: true })
    },
    getBindedAddresses: async (c: Context<HonoCustomType>) => {
        const { user_id } = c.get("userPayload");
        const results = await UserBindAddressModule.getBindedAddressesById(c, user_id);
        return c.json({
            results: results,
        });
    },
    getBindedAddressListById: async (
        c: Context<HonoCustomType>, user_id: number | string
    ): Promise<string[]> => {
        const bindedAddressList = await UserBindAddressModule.getBindedAddressesById(c, user_id);
        return bindedAddressList.map((item) => item.name);
    },
    getBindedAddressesById: async (
        c: Context<HonoCustomType>, user_id: number | string
    ): Promise<{
        id: number;
        name: string;
        mail_count: number;
        send_count: number;
        created_at: string;
        updated_at: string;
    }[]> => {
        const msgs = i18n.getMessagesbyContext(c);
        if (!user_id) {
            throw new Error(msgs.UserNotFoundMsg);
        }
        // select binded address
        const { results } = await c.env.DB.prepare(
            `SELECT a.*,`
            + ` (SELECT COUNT(*) FROM raw_mails WHERE address = a.name) AS mail_count,`
            + ` (SELECT COUNT(*) FROM sendbox WHERE address = a.name) AS send_count`
            + ` FROM address a `
            + ` JOIN users_address ua `
            + ` ON ua.address_id = a.id `
            + ` WHERE ua.user_id = ?`
            + ` ORDER BY a.id DESC`
        ).bind(user_id).all<{
            id: number;
            name: string;
            mail_count: number;
            send_count: number;
            created_at: string;
            updated_at: string;
        }>();
        return results || [];
    },
    getBindedAddressJwt: async (c: Context<HonoCustomType>) => {
        const { address_id } = c.req.param();
        // check binded
        const { user_id } = c.get("userPayload");
        if (!address_id || !user_id) {
            return c.text("Invalid address or user token", 400)
        }
        // check users_address if address binded
        const db_user_id = await c.env.DB.prepare(
            `SELECT user_id FROM users_address WHERE address_id = ? and user_id = ?`
        ).bind(address_id, user_id).first("user_id");
        if (!db_user_id) {
            return c.text("Address not binded", 400)
        }
        // generate jwt
        const name = await c.env.DB.prepare(
            `SELECT name FROM address WHERE id = ? `
        ).bind(address_id).first("name");
        const jwt = await Jwt.sign({
            address: name,
            address_id: address_id
        }, c.env.JWT_SECRET, "HS256")
        return c.json({
            jwt: jwt
        })
    },
    transferAddress: async (c: Context<HonoCustomType>) => {
        const { user_id } = c.get("userPayload");
        const { address_id, target_user_email } = await c.req.json();
        // check if address exists
        const addressRow = await c.env.DB.prepare(
            `SELECT id, name FROM address where id = ?`
        ).bind(address_id).first<{ id: number, name: string }>();
        if (!addressRow?.name) {
            return c.text("Address not found", 400)
        }
        const { id: db_address_id, name: address } = addressRow;
        // check if user exists
        const db_user_id = await c.env.DB.prepare(
            `SELECT id FROM users where id = ?`
        ).bind(user_id).first("id");
        if (!db_user_id) {
            return c.text("User not found", 400)
        }
        // check if target user exists
        const target_user_id = await c.env.DB.prepare(
            `SELECT id FROM users where user_email = ?`
        ).bind(target_user_email).first<number>("id");
        if (!target_user_id) {
            return c.text("Target user not found", 400)
        }
        // check target user binded address count
        const value = await getJsonSetting(c, CONSTANTS.USER_SETTINGS_KEY);
        const settings = new UserSettings(value);
        // get target user role
        const userRoleObj = await commonGetUserRole(c, target_user_id);
        // check role-based max address count first, fallback to global settings
        const maxAddressCount = await getMaxAddressCount(c, userRoleObj?.role, settings);
        // The cap check, the ownership move and the address re-creation run in
        // one transaction. The moved row is tagged with the negated address id
        // so the later statements only act if the move happened in this
        // transaction; the tag is never visible outside of it.
        const pendingAddressId = -db_address_id;
        let results: D1Result[];
        try {
            results = await c.env.DB.batch([
                c.env.DB.prepare(
                    `SELECT COUNT(*) as count FROM users_address`
                    + ` WHERE user_id = ? AND address_id = ?`
                ).bind(user_id, db_address_id),
                c.env.DB.prepare(
                    `UPDATE users_address SET user_id = ?, address_id = ?`
                    + ` WHERE user_id = ? AND address_id = ?`
                    + ` AND (? <= 0`
                    + ` OR (SELECT COUNT(*) FROM users_address WHERE user_id = ?) < ?)`
                ).bind(
                    target_user_id, pendingAddressId,
                    user_id, db_address_id,
                    maxAddressCount, target_user_id, maxAddressCount
                ),
                c.env.DB.prepare(
                    `DELETE FROM address WHERE id = ?`
                    + ` AND EXISTS (SELECT 1 FROM users_address WHERE address_id = ?)`
                ).bind(db_address_id, pendingAddressId),
                c.env.DB.prepare(
                    `INSERT INTO address(name) SELECT ?`
                    + ` WHERE EXISTS (SELECT 1 FROM users_address WHERE address_id = ?)`
                ).bind(address, pendingAddressId),
                c.env.DB.prepare(
                    `UPDATE users_address`
                    + ` SET address_id = (SELECT id FROM address WHERE name = ?)`
                    + ` WHERE address_id = ?`
                ).bind(address, pendingAddressId),
            ]);
        } catch (e) {
            const error = e as Error;
            if (error.message && error.message.includes("UNIQUE")) {
                return c.text("Address already binded, please unbind first", 400)
            }
            return c.text("Failed to transfer address", 500)
        }
        const [ownedResult, movedResult] = results;
        const ownedCount = (ownedResult.results?.[0] as { count?: number } | undefined)?.count;
        if (!ownedCount) return c.text("Address not binded", 400)
        if (!movedResult.meta?.changes) {
            return c.text("Target User Max address count reached", 400)
        }
        // unbind telegram address
        await unbindTelegramByAddress(c, address);
        await updateAddressUpdatedAt(c, address);
        return c.json({ success: true })
    }
}

export default UserBindAddressModule;
