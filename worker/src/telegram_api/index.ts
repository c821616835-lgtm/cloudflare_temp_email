import { Hono } from 'hono'
import { ServerResponse } from 'node:http'
import { Writable } from 'node:stream'

import { newTelegramBot, initTelegramBotCommands, sendMailToTelegram } from './telegram'
import settings from './settings'
import miniapp from './miniapp'
import { getStringValue } from '../utils'

export const api = new Hono<HonoCustomType>();
export { sendMailToTelegram }

api.use("/telegram/*", async (c, next) => {
    if (!c.env.TELEGRAM_BOT_TOKEN) {
        return c.text("TELEGRAM_BOT_TOKEN is required", 400);
    }
    if (!c.env.KV) {
        return c.text("KV is required", 400);
    }
    return await next();
});

api.use("/admin/telegram/*", async (c, next) => {
    if (!c.env.TELEGRAM_BOT_TOKEN) {
        return c.text("TELEGRAM_BOT_TOKEN is required", 400);
    }
    if (!c.env.KV) {
        return c.text("KV is required", 400);
    }
    return await next();
});

const TELEGRAM_SECRET_HEADER = "X-Telegram-Bot-Api-Secret-Token";
// https://core.telegram.org/bots/api#setwebhook
const TELEGRAM_SECRET_PATTERN = /^[A-Za-z0-9_-]{1,256}$/;

const secretMatches = async (expected: string, provided: string | undefined): Promise<boolean> => {
    if (!provided) {
        return false;
    }
    const encoder = new TextEncoder();
    const [a, b] = await Promise.all([
        crypto.subtle.digest("SHA-256", encoder.encode(expected)),
        crypto.subtle.digest("SHA-256", encoder.encode(provided)),
    ]);
    const x = new Uint8Array(a);
    const y = new Uint8Array(b);
    let diff = 0;
    for (let i = 0; i < x.length; i++) {
        diff |= x[i] ^ y[i];
    }
    return diff === 0;
}

api.post("/telegram/webhook", async (c) => {
    const secret = getStringValue(c.env.TELEGRAM_WEBHOOK_SECRET);
    if (!secret) {
        return c.text("TELEGRAM_WEBHOOK_SECRET is required", 403);
    }
    if (!await secretMatches(secret, c.req.header(TELEGRAM_SECRET_HEADER))) {
        return c.text("Unauthorized", 401);
    }
    const token = c.env.TELEGRAM_BOT_TOKEN;
    const bot = newTelegramBot(c, token);
    let body = null;
    const res = new Writable();
    Object.assign(res, {
        headersSent: false,
        setHeader: (name: string, value: string) => c.header(name, value),
        end: (data: any) => body = data,
    });
    const reqJson = await c.req.json();
    await bot.handleUpdate(reqJson, res as ServerResponse);
    return c.body(body);
});

api.post("/admin/telegram/init", async (c) => {
    const secret = getStringValue(c.env.TELEGRAM_WEBHOOK_SECRET);
    if (!secret) {
        return c.text("TELEGRAM_WEBHOOK_SECRET is required", 403);
    }
    if (!TELEGRAM_SECRET_PATTERN.test(secret)) {
        return c.text("TELEGRAM_WEBHOOK_SECRET must be 1-256 characters of A-Z, a-z, 0-9, _ or -", 400);
    }
    const domain = new URL(c.req.url).host;
    const token = c.env.TELEGRAM_BOT_TOKEN;
    const webhookUrl = `https://${domain}/telegram/webhook`;
    console.log(`setting webhook to ${webhookUrl}`);
    const bot = newTelegramBot(c, token);
    await bot.telegram.setWebhook(webhookUrl, { secret_token: secret })
    await initTelegramBotCommands(bot);
    return c.json({
        message: "webhook set successfully",
    });
});

api.get("/admin/telegram/status", async (c) => {
    const token = c.env.TELEGRAM_BOT_TOKEN;
    const bot = newTelegramBot(c, token);
    const info = await bot.telegram.getWebhookInfo()
    const commands = await bot.telegram.getMyCommands()
    return c.json({ info, commands });
});

api.get("/admin/telegram/settings", settings.getTelegramSettings);
api.post("/admin/telegram/settings", settings.saveTelegramSettings);
api.post("/telegram/get_bind_address", miniapp.getTelegramBindAddress);
api.post("/telegram/new_address", miniapp.newTelegramAddress);
api.post("/telegram/bind_address", miniapp.bindAddress);
api.post("/telegram/unbind_address", miniapp.unbindAddress);
api.post("/telegram/get_mail", miniapp.getMail);
