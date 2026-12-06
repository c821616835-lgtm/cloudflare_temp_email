import { Context } from "hono";
import { Jwt } from "hono/utils/jwt";
import { CONSTANTS } from "../constants";
import { getBooleanValue, getIntValue, getJsonSetting } from "../utils";
import { deleteAddressWithData, newAddress, generateRandomName } from "../common";

// KV has no atomic read-modify-write, so the per-user binding list and the
// TG_MAX_ADDRESS cap live in D1. The KV list is only a mirror of these rows.
const TG_BINDING_TABLE_SQL = `CREATE TABLE IF NOT EXISTS telegram_address_binding (
    id INTEGER PRIMARY KEY,
    user_id TEXT NOT NULL,
    address TEXT NOT NULL,
    jwt TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_id, jwt)
)`;
const TG_PENDING_ADDRESS_PREFIX = "__pending__:";
const TG_PENDING_EXPIRE_MINUTES = 10;

let tgBindingTableReady = false;

const getTgMaxAddress = (c: Context<HonoCustomType>): number => {
    return getIntValue(c.env.TG_MAX_ADDRESS, 5);
}

const getTgUserKvKey = (userId: string): string => {
    return `${CONSTANTS.TG_KV_PREFIX}:${userId}`;
}

const ensureTelegramBindings = async (
    c: Context<HonoCustomType>, userId: string
): Promise<void> => {
    if (!tgBindingTableReady) {
        await c.env.DB.prepare(TG_BINDING_TABLE_SQL).run();
        tgBindingTableReady = true;
    }
    const count = await c.env.DB.prepare(
        `SELECT COUNT(*) AS count FROM telegram_address_binding WHERE user_id = ?`
    ).bind(userId).first<number>("count");
    if (count) {
        return;
    }
    // import the legacy KV list once; the statement is a no-op if any row exists
    const kvList = await c.env.KV.get<string[]>(getTgUserKvKey(userId), 'json') || [];
    if (!Array.isArray(kvList) || kvList.length === 0) {
        return;
    }
    const entries = [] as { address: string, jwt: string }[];
    for (const jwt of kvList) {
        if (typeof jwt !== "string") continue;
        let address = "";
        try {
            const payload = await Jwt.verify(jwt, c.env.JWT_SECRET, "HS256");
            address = (payload.address as string) || "";
        } catch (e) {
            console.log(`导入地址凭证失败: ${(e as Error).message}`);
        }
        entries.push({ address, jwt });
    }
    if (entries.length === 0) {
        return;
    }
    await c.env.DB.prepare(
        `INSERT OR IGNORE INTO telegram_address_binding (user_id, address, jwt)`
        + ` SELECT ?, json_extract(value, '$.address'), json_extract(value, '$.jwt')`
        + ` FROM json_each(?)`
        + ` WHERE NOT EXISTS (SELECT 1 FROM telegram_address_binding WHERE user_id = ?)`
        + ` ORDER BY key`
    ).bind(userId, JSON.stringify(entries), userId).run();
}

export const getTelegramJwtList = async (
    c: Context<HonoCustomType>, userId: string
): Promise<string[]> => {
    await ensureTelegramBindings(c, userId);
    const { results } = await c.env.DB.prepare(
        `SELECT jwt FROM telegram_address_binding`
        + ` WHERE user_id = ? AND jwt IS NOT NULL ORDER BY id`
    ).bind(userId).all<{ jwt: string }>();
    return (results || []).map((row) => row.jwt);
}

const syncTelegramKvList = async (
    c: Context<HonoCustomType>, userId: string
): Promise<string[]> => {
    const jwtList = await getTelegramJwtList(c, userId);
    await c.env.KV.put(getTgUserKvKey(userId), JSON.stringify(jwtList));
    return jwtList;
}

export const removeTelegramJwts = async (
    c: Context<HonoCustomType>, userId: string, jwts: string[]
): Promise<string[]> => {
    await ensureTelegramBindings(c, userId);
    for (const jwt of jwts) {
        await c.env.DB.prepare(
            `DELETE FROM telegram_address_binding WHERE user_id = ? AND jwt = ?`
        ).bind(userId, jwt).run();
    }
    return await syncTelegramKvList(c, userId);
}

export const tgUserNewAddress = async (
    c: Context<HonoCustomType>, userId: string, address: string
): Promise<{ address: string, jwt: string, password?: string | null }> => {
    if (c.env.RATE_LIMITER) {
        const { success } = await c.env.RATE_LIMITER.limit(
            { key: `${CONSTANTS.TG_KV_PREFIX}:${userId}` }
        )
        if (!success) {
            throw Error("Rate limit exceeded")
        }
    }
    // Check if custom address names are disabled
    const disableCustomAddressName = getBooleanValue(c.env.DISABLE_CUSTOM_ADDRESS_NAME);

    // Parse address parameter - handle empty or whitespace-only address
    const trimmedAddress = address ? address.trim() : "";
    const [name, domain] = trimmedAddress.includes("@") ? trimmedAddress.split("@") : [trimmedAddress, null];
    await ensureTelegramBindings(c, userId);
    // Generate name if disabled or not provided
    const finalName = (!name || disableCustomAddressName) ? generateRandomName(c) : name;

    // check name block list
    const value = await getJsonSetting(c, CONSTANTS.ADDRESS_BLOCK_LIST_KEY);
    const blockList = (value || []) as string[];
    if (blockList.some((item) => finalName.includes(item))) {
        throw Error(`Name[${finalName}]is blocked`);
    }

    // reserve a slot before the address row is created, so a call that loses
    // the race against the cap never creates a mailbox
    await c.env.DB.prepare(
        `DELETE FROM telegram_address_binding`
        + ` WHERE user_id = ? AND jwt IS NULL AND address LIKE ?`
        + ` AND created_at < datetime('now', ?)`
    ).bind(userId, `${TG_PENDING_ADDRESS_PREFIX}%`, `-${TG_PENDING_EXPIRE_MINUTES} minutes`).run();
    const reservation = `${TG_PENDING_ADDRESS_PREFIX}${crypto.randomUUID()}`;
    const { meta: reserveMeta } = await c.env.DB.prepare(
        `INSERT INTO telegram_address_binding (user_id, address)`
        + ` SELECT ?, ?`
        + ` WHERE (SELECT COUNT(*) FROM telegram_address_binding WHERE user_id = ?) < ?`
    ).bind(userId, reservation, userId, getTgMaxAddress(c)).run();
    if (!reserveMeta?.changes) {
        throw Error("绑定地址数量已达上限");
    }

    let res: { address: string, jwt: string, password?: string | null };
    try {
        res = await newAddress(c, {
            name: finalName,
            domain,
            enablePrefix: true
        });
    } catch (e) {
        await c.env.DB.prepare(
            `DELETE FROM telegram_address_binding WHERE user_id = ? AND address = ?`
        ).bind(userId, reservation).run();
        throw e;
    }
    const { meta: bindMeta } = await c.env.DB.prepare(
        `UPDATE telegram_address_binding SET address = ?, jwt = ?`
        + ` WHERE user_id = ? AND address = ? AND jwt IS NULL`
    ).bind(res.address, res.jwt, userId, reservation).run();
    if (!bindMeta?.changes) {
        throw Error("绑定地址数量已达上限");
    }
    await syncTelegramKvList(c, userId);
    // for mail push to telegram
    await c.env.KV.put(`${CONSTANTS.TG_KV_PREFIX}:${res.address}`, userId.toString());
    return res;
}

export const jwtListToAddressData = async (
    c: Context<HonoCustomType>, jwtList: string[]
): Promise<{
    addressList: string[], addressIdMap: Record<string, number>,
    invalidJwtList: string[]
}> => {
    const addressList = [] as string[];
    const addressIdMap = {} as Record<string, number>;
    const invalidJwtList = [] as string[];
    for (const jwt of jwtList) {
        try {
            const { address, address_id } = await Jwt.verify(jwt, c.env.JWT_SECRET, "HS256");
            const name = await c.env.DB.prepare(
                `SELECT name FROM address WHERE id = ? `
            ).bind(address_id).first("name");
            if (!name) {
                addressList.push("无效地址");
                invalidJwtList.push(jwt);
                continue;
            }
            addressList.push(address as string);
            addressIdMap[address as string] = address_id as number;
        } catch (e) {
            addressList.push("无效凭证");
            invalidJwtList.push(jwt);
            console.log(`获取地址列表失败: ${(e as Error).message}`);
        }
    }
    return { addressList, addressIdMap, invalidJwtList };
}

export const bindTelegramAddress = async (
    c: Context<HonoCustomType>, userId: string, jwt: string
): Promise<string> => {
    const { address } = await Jwt.verify(jwt, c.env.JWT_SECRET, "HS256");
    if (!address) {
        throw Error("无效凭证");
    }
    await ensureTelegramBindings(c, userId);
    // the duplicate check, the cap check and the insert are one statement
    const { meta } = await c.env.DB.prepare(
        `INSERT OR IGNORE INTO telegram_address_binding (user_id, address, jwt)`
        + ` SELECT ?, ?, ?`
        + ` WHERE NOT EXISTS (SELECT 1 FROM telegram_address_binding WHERE user_id = ? AND (address = ? OR jwt = ?))`
        + ` AND (SELECT COUNT(*) FROM telegram_address_binding WHERE user_id = ?) < ?`
    ).bind(
        userId, address, jwt,
        userId, address, jwt,
        userId, getTgMaxAddress(c)
    ).run();
    if (!meta?.changes) {
        const existing = await c.env.DB.prepare(
            `SELECT id FROM telegram_address_binding WHERE user_id = ? AND (address = ? OR jwt = ?)`
        ).bind(userId, address, jwt).first("id");
        if (existing) {
            return address as string;
        }
        throw Error("绑定地址数量已达上限, 请先 /cleaninvalidaddress");
    }
    await syncTelegramKvList(c, userId);
    // for mail push to telegram
    await c.env.KV.put(`${CONSTANTS.TG_KV_PREFIX}:${address}`, userId.toString());
    return address as string;
}

export const unbindTelegramAddress = async (
    c: Context<HonoCustomType>, userId: string, address: string
): Promise<boolean> => {
    await ensureTelegramBindings(c, userId);
    await c.env.DB.prepare(
        `DELETE FROM telegram_address_binding WHERE user_id = ? AND address = ? AND jwt IS NOT NULL`
    ).bind(userId, address).run();
    await syncTelegramKvList(c, userId);
    await c.env.KV.delete(`${CONSTANTS.TG_KV_PREFIX}:${address}`);
    return true;
}

export const unbindTelegramByAddress = async (
    c: Context<HonoCustomType>, address: string
): Promise<boolean> => {
    if (!c.env.KV) return true;
    const userId = await c.env.KV.get<string>(`${CONSTANTS.TG_KV_PREFIX}:${address}`)
    if (userId) {
        return await unbindTelegramAddress(c, userId, address);
    }
    return true;
}


export const deleteTelegramAddress = async (
    c: Context<HonoCustomType>, userId: string, address: string
): Promise<boolean> => {
    const jwtList = await getTelegramJwtList(c, userId);
    const { addressIdMap } = await jwtListToAddressData(c, jwtList);
    if (!(address in addressIdMap)) {
        throw Error("此地址不属于您");
    }
    await deleteAddressWithData(c, null, addressIdMap[address])
    return true;
}
