/**
 * Spec for the mailbox webhook test route.
 *
 * These tests call the worker fetch handler. They fail while a mailbox that
 * the admin allow list excludes can still make the worker request a URL from
 * the request body. They pass once that route refuses before any outbound
 * request, using the same allow-list decision a single lookup returned.
 *
 * Run: node tests/run-webhook-allowlist-tests.mjs
 */
import assert from 'node:assert/strict';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { test } from 'node:test';
import { CONSTANTS } from '../src/constants';
import { triggerWebhook } from '../src/common';
import worker from '../src/worker';

const ALLOWED_ADDRESS = 'allowed@example.com';
const BLOCKED_ADDRESS = 'blocked@example.com';
const DOMAIN = 'example.com';

type Hit = {
    url: string;
    method: string;
    headers: IncomingMessage['headers'];
    body: string;
};

type MemoryKvOptions = {
    /**
     * When set, the first JSON read of this key is the stored value and every
     * later read is an allow-list that permits every address. A check that
     * looks the allow list up again must not send the request.
     */
    reopenOnSecondRead?: string;
};

class MemoryKv {
    private readonly values = new Map<string, string>();
    private readonly reads = new Map<string, number>();

    constructor(private readonly options: MemoryKvOptions = {}) {}

    async get(key: string, type?: string | { type?: string }): Promise<unknown> {
        const typeName = typeof type === 'string' ? type : type?.type;
        const count = (this.reads.get(key) ?? 0) + 1;
        this.reads.set(key, count);
        if (this.options.reopenOnSecondRead === key && count > 1) {
            const reopened = { enableAllowList: false, allowList: [] as string[] };
            return typeName === 'json' ? reopened : JSON.stringify(reopened);
        }
        const raw = this.values.get(key);
        if (raw === undefined) {
            return null;
        }
        if (typeName === 'json') {
            return JSON.parse(raw);
        }
        return raw;
    }

    async put(key: string, value: string): Promise<void> {
        this.values.set(key, String(value));
    }

    has(key: string): boolean {
        return this.values.has(key);
    }

    resetReads(): void {
        this.reads.clear();
    }
}

class MemoryDb {
    prepare(_sql: string) {
        return {
            bind(..._args: unknown[]) {
                return {
                    async first(_column?: string) {
                        return null;
                    },
                    async run() {
                        return { success: true };
                    },
                    async all() {
                        return { results: [] };
                    },
                };
            },
        };
    }
}

function createEnv(kv: MemoryKv, options?: { enableWebhook?: boolean | string }) {
    const env: {
        DB: MemoryDb;
        KV: MemoryKv;
        JWT_SECRET: string;
        ENABLE_WEBHOOK?: boolean | string;
        ENABLE_USER_CREATE_EMAIL: boolean;
        DOMAINS: string[];
        DEFAULT_DOMAINS: string[];
    } = {
        DB: new MemoryDb(),
        KV: kv,
        JWT_SECRET: 'placeholder-jwt-secret',
        ENABLE_USER_CREATE_EMAIL: true,
        DOMAINS: [DOMAIN],
        DEFAULT_DOMAINS: [DOMAIN],
    };
    if (options && 'enableWebhook' in options) {
        if (options.enableWebhook !== undefined) {
            env.ENABLE_WEBHOOK = options.enableWebhook;
        }
    } else {
        env.ENABLE_WEBHOOK = true;
    }
    return env;
}

function adminSettings(enableAllowList: boolean, allowList: string[]) {
    return JSON.stringify({ enableAllowList, allowList });
}

async function listenProbe(): Promise<{
    hits: Hit[];
    origin: string;
    close: () => Promise<void>;
}> {
    const hits: Hit[] = [];
    const server = createServer((req: IncomingMessage, res: ServerResponse) => {
        const chunks: Buffer[] = [];
        const hit: Hit = {
            url: req.url || '',
            method: req.method || '',
            headers: req.headers,
            body: '',
        };
        hits.push(hit);
        req.on('data', (chunk) => chunks.push(chunk));
        req.on('end', () => {
            hit.body = Buffer.concat(chunks).toString('utf8');
            res.statusCode = 404;
            res.statusMessage = 'Not Found';
            res.end('missing');
        });
    });
    await new Promise<void>((resolve) => {
        server.listen(0, '127.0.0.1', () => resolve());
    });
    const address = server.address();
    if (address === null || typeof address === 'string') {
        throw new Error('probe server did not bind a port');
    }
    return {
        hits,
        origin: `http://127.0.0.1:${address.port}`,
        close: () => new Promise((resolve, reject) => {
            server.close((err) => err ? reject(err) : resolve());
        }),
    };
}

async function createMailbox(env: ReturnType<typeof createEnv>, name: string): Promise<string> {
    const response = await worker.fetch(new Request('http://worker.test/api/new_address', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, domain: DOMAIN }),
    }), env);
    const text = await response.text();
    assert.equal(response.status, 200, text);
    const created = JSON.parse(text) as { jwt?: string; address?: string };
    assert.equal(created.address, `${name}@${DOMAIN}`);
    assert.equal(typeof created.jwt, 'string');
    return created.jwt as string;
}

function webhookBody(url: string, method: string) {
    return {
        enabled: true,
        url,
        method,
        headers: JSON.stringify({
            'Content-Type': 'application/json',
            'Authorization': 'Bearer placeholder-caller-token',
            'X-Probe': 'mailbox-webhook',
        }),
        body: JSON.stringify({
            marker: 'probe-marker',
            to: '${to}',
            address: ALLOWED_ADDRESS,
        }),
        address: ALLOWED_ADDRESS,
    };
}

async function postWebhookTest(env: ReturnType<typeof createEnv>, jwt: string | undefined, payload: unknown) {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (jwt) {
        headers.Authorization = `Bearer ${jwt}`;
    }
    return worker.fetch(new Request('http://worker.test/api/webhook/test', {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
    }), env);
}

async function settle() {
    await new Promise((resolve) => setTimeout(resolve, 100));
}

test('anonymous mailbox creation is the credential the webhook routes accept', async () => {
    const kv = new MemoryKv();
    kv.put(CONSTANTS.WEBHOOK_KV_SETTINGS_KEY, adminSettings(true, [ALLOWED_ADDRESS]));
    const env = createEnv(kv);
    const jwt = await createMailbox(env, 'blocked');
    const probe = await listenProbe();
    try {
        const response = await postWebhookTest(env, jwt, webhookBody(`${probe.origin}/probe`, 'POST'));
        const text = await response.text();
        await settle();
        assert.notEqual(response.status, 401, text);
    } finally {
        await probe.close();
    }
});

test('a mailbox omitted from the allow list cannot make the worker request the supplied URL', async () => {
    const kv = new MemoryKv({ reopenOnSecondRead: CONSTANTS.WEBHOOK_KV_SETTINGS_KEY });
    await kv.put(CONSTANTS.WEBHOOK_KV_SETTINGS_KEY, adminSettings(true, [ALLOWED_ADDRESS]));
    const env = createEnv(kv);
    const jwt = await createMailbox(env, 'blocked');
    const probe = await listenProbe();
    await kv.put(`${CONSTANTS.WEBHOOK_KV_USER_SETTINGS_KEY}:${BLOCKED_ADDRESS}`, JSON.stringify({
        enabled: true,
        url: `${probe.origin}/stored`,
        method: 'POST',
        headers: JSON.stringify({ 'Content-Type': 'application/json' }),
        body: '{"marker":"stored"}',
    }));
    try {
        const payload = webhookBody(`${probe.origin}/probe`, 'PUT');
        payload.enabled = true;
        kv.resetReads();
        const response = await postWebhookTest(env, jwt, payload);
        const text = await response.text();
        await settle();
        assert.equal(probe.hits.length, 0, `status=${response.status} body=${JSON.stringify(text)} outbound=${JSON.stringify(probe.hits.map((hit) => ({
            url: hit.url,
            method: hit.method,
        })))}`);
        assert.equal(response.status, 403, text);
        assert.equal(text.includes('404'), false, text);
        assert.equal(text.includes('Not Found'), false, text);
        assert.equal(text.includes(probe.origin), false, text);
    } finally {
        await probe.close();
    }
});

test('a disabled webhook payload still cannot be fetched for an omitted mailbox', async () => {
    const kv = new MemoryKv({ reopenOnSecondRead: CONSTANTS.WEBHOOK_KV_SETTINGS_KEY });
    await kv.put(CONSTANTS.WEBHOOK_KV_SETTINGS_KEY, adminSettings(true, [ALLOWED_ADDRESS]));
    const env = createEnv(kv);
    const jwt = await createMailbox(env, 'blocked');
    const probe = await listenProbe();
    try {
        const payload = webhookBody(`${probe.origin}/disabled`, 'POST');
        payload.enabled = false;
        kv.resetReads();
        const response = await postWebhookTest(env, jwt, payload);
        const text = await response.text();
        await settle();
        assert.equal(probe.hits.length, 0);
        assert.equal(response.status, 403, text);
    } finally {
        await probe.close();
    }
});

test('an empty allow list omits every mailbox from webhook test', async () => {
    const kv = new MemoryKv({ reopenOnSecondRead: CONSTANTS.WEBHOOK_KV_SETTINGS_KEY });
    await kv.put(CONSTANTS.WEBHOOK_KV_SETTINGS_KEY, adminSettings(true, []));
    const env = createEnv(kv);
    const jwt = await createMailbox(env, 'allowed');
    const probe = await listenProbe();
    try {
        kv.resetReads();
        const response = await postWebhookTest(env, jwt, webhookBody(`${probe.origin}/empty`, 'POST'));
        const text = await response.text();
        await settle();
        assert.equal(probe.hits.length, 0);
        assert.equal(response.status, 403, text);
    } finally {
        await probe.close();
    }
});

test('saving webhook settings already rejects an omitted mailbox before writing them', async () => {
    const kv = new MemoryKv();
    await kv.put(CONSTANTS.WEBHOOK_KV_SETTINGS_KEY, adminSettings(true, [ALLOWED_ADDRESS]));
    const env = createEnv(kv);
    const jwt = await createMailbox(env, 'blocked');
    const probe = await listenProbe();
    try {
        const response = await worker.fetch(new Request('http://worker.test/api/webhook/settings', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Authorization: `Bearer ${jwt}`,
            },
            body: JSON.stringify(webhookBody(`${probe.origin}/saved`, 'POST')),
        }), env);
        const text = await response.text();
        await settle();
        assert.equal(response.status, 403, text);
        assert.equal(kv.has(`${CONSTANTS.WEBHOOK_KV_USER_SETTINGS_KEY}:${BLOCKED_ADDRESS}`), false);
        assert.equal(probe.hits.length, 0);
    } finally {
        await probe.close();
    }
});

test('incoming mail does not deliver a user webhook for an omitted mailbox', async () => {
    const kv = new MemoryKv();
    await kv.put(CONSTANTS.WEBHOOK_KV_SETTINGS_KEY, adminSettings(true, [ALLOWED_ADDRESS]));
    await kv.put(`${CONSTANTS.WEBHOOK_KV_USER_SETTINGS_KEY}:${BLOCKED_ADDRESS}`, JSON.stringify({
        enabled: true,
        url: '',
        method: 'POST',
        headers: JSON.stringify({ 'Content-Type': 'application/json' }),
        body: '{"marker":"stored"}',
    }));
    const env = createEnv(kv);
    const probe = await listenProbe();
    try {
        const stored = JSON.parse(await kv.get(
            `${CONSTANTS.WEBHOOK_KV_USER_SETTINGS_KEY}:${BLOCKED_ADDRESS}`,
        ) as string) as { url: string };
        stored.url = `${probe.origin}/delivered`;
        await kv.put(
            `${CONSTANTS.WEBHOOK_KV_USER_SETTINGS_KEY}:${BLOCKED_ADDRESS}`,
            JSON.stringify(stored),
        );
        await triggerWebhook(
            { env } as unknown as Parameters<typeof triggerWebhook>[0],
            BLOCKED_ADDRESS,
            { rawEmail: '' },
            'message-id',
        );
        await settle();
        assert.equal(probe.hits.length, 0);
    } finally {
        await probe.close();
    }
});

test('a mailbox on the allow list can still test the URL it submitted', async () => {
    const kv = new MemoryKv();
    await kv.put(CONSTANTS.WEBHOOK_KV_SETTINGS_KEY, adminSettings(true, [ALLOWED_ADDRESS]));
    await kv.put(`${CONSTANTS.WEBHOOK_KV_USER_SETTINGS_KEY}:${ALLOWED_ADDRESS}`, JSON.stringify({
        enabled: true,
        url: 'http://stored.invalid/other-user',
        method: 'DELETE',
        headers: JSON.stringify({ 'Content-Type': 'text/plain' }),
        body: 'stored-body',
    }));
    const env = createEnv(kv);
    const jwt = await createMailbox(env, 'allowed');
    const probe = await listenProbe();
    try {
        const response = await postWebhookTest(env, jwt, webhookBody(`${probe.origin}/chosen`, 'POST'));
        const text = await response.text();
        await settle();
        assert.notEqual(response.status, 403, text);
        assert.equal(probe.hits.length, 1, text);
        assert.equal(probe.hits[0].url, '/chosen');
        assert.equal(probe.hits[0].method, 'POST');
        assert.equal(probe.hits[0].headers['x-probe'], 'mailbox-webhook');
        assert.equal(probe.hits[0].body.includes('probe-marker'), true, probe.hits[0].body);
        assert.equal(probe.hits[0].body.includes(ALLOWED_ADDRESS), true, probe.hits[0].body);
        assert.equal(probe.hits[0].body.includes(BLOCKED_ADDRESS), false, probe.hits[0].body);
    } finally {
        await probe.close();
    }
});

test('with the allow list disabled, a mailbox can test its webhook URL', async () => {
    const kv = new MemoryKv();
    await kv.put(CONSTANTS.WEBHOOK_KV_SETTINGS_KEY, adminSettings(false, []));
    const env = createEnv(kv);
    const jwt = await createMailbox(env, 'blocked');
    const probe = await listenProbe();
    try {
        const response = await postWebhookTest(env, jwt, webhookBody(`${probe.origin}/open`, 'POST'));
        const text = await response.text();
        await settle();
        assert.notEqual(response.status, 403, text);
        assert.equal(probe.hits.length, 1, text);
        assert.equal(probe.hits[0].url, '/open');
    } finally {
        await probe.close();
    }
});

test('webhook routes stay closed when webhooks are not enabled', async () => {
    const kv = new MemoryKv();
    await kv.put(CONSTANTS.WEBHOOK_KV_SETTINGS_KEY, adminSettings(false, []));
    const env = createEnv(kv, { enableWebhook: undefined });
    const jwt = await createMailbox(env, 'blocked');
    const probe = await listenProbe();
    try {
        const response = await postWebhookTest(env, jwt, webhookBody(`${probe.origin}/closed`, 'POST'));
        const text = await response.text();
        await settle();
        assert.equal(response.status, 403, text);
        assert.equal(probe.hits.length, 0);
    } finally {
        await probe.close();
    }
});

test('a mailbox credential cannot call the admin mail webhook test', async () => {
    const kv = new MemoryKv();
    await kv.put(CONSTANTS.WEBHOOK_KV_SETTINGS_KEY, adminSettings(true, []));
    const env = createEnv(kv);
    const jwt = await createMailbox(env, 'blocked');
    const probe = await listenProbe();
    try {
        const response = await worker.fetch(new Request('http://worker.test/admin/mail_webhook/test', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Authorization: `Bearer ${jwt}`,
            },
            body: JSON.stringify(webhookBody(`${probe.origin}/admin`, 'POST')),
        }), env);
        const text = await response.text();
        await settle();
        assert.equal(response.status, 401, text);
        assert.equal(probe.hits.length, 0);
    } finally {
        await probe.close();
    }
});

test('webhook test without a mailbox credential does not send a request', async () => {
    const kv = new MemoryKv();
    await kv.put(CONSTANTS.WEBHOOK_KV_SETTINGS_KEY, adminSettings(false, []));
    const env = createEnv(kv);
    const probe = await listenProbe();
    try {
        const response = await postWebhookTest(env, undefined, webhookBody(`${probe.origin}/anon`, 'POST'));
        await response.text();
        await settle();
        assert.equal(response.status, 401);
        assert.equal(probe.hits.length, 0);
    } finally {
        await probe.close();
    }
});
