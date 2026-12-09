import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test, before, after, describe } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';

const frontendRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const chromePath = process.env.CHROME_PATH || '/usr/bin/google-chrome';

let server;
let baseUrl;
let chrome;
let userDataDir;

async function startServer() {
    server = await createServer({
        configFile: path.join(frontendRoot, 'vite.config.js'),
        root: frontendRoot,
        server: { host: '127.0.0.1', port: 5199, strictPort: false },
        logLevel: 'error',
    });
    await server.listen();
    const address = server.httpServer.address();
    baseUrl = `http://127.0.0.1:${address.port}`;
}

function startChrome() {
    chrome = spawn(chromePath, [
        '--headless=new',
        '--no-sandbox',
        '--disable-gpu',
        '--disable-dev-shm-usage',
        `--user-data-dir=${userDataDir}`,
        '--remote-debugging-port=9333',
        '--window-size=1280,900',
        'about:blank',
    ], { stdio: 'ignore' });
}

async function waitForJson(url, timeoutMs = 15000) {
    const started = Date.now();
    let lastError;
    while (Date.now() - started < timeoutMs) {
        try {
            const response = await fetch(url);
            if (response.ok) return await response.json();
        } catch (error) {
            lastError = error;
        }
        await new Promise((resolve) => setTimeout(resolve, 100));
    }
    throw lastError || new Error(`timed out waiting for ${url}`);
}

function connectSocket(wsUrl) {
    const ws = new WebSocket(wsUrl);
    let id = 0;
    const pending = new Map();
    const listeners = new Map();
    ws.addEventListener('message', (event) => {
        const message = JSON.parse(event.data);
        if (message.id && pending.has(message.id)) {
            const { resolve, reject } = pending.get(message.id);
            pending.delete(message.id);
            if (message.error) reject(new Error(JSON.stringify(message.error)));
            else resolve(message.result);
            return;
        }
        const hooks = listeners.get(message.method) || [];
        for (const hook of hooks) hook(message.params);
    });
    const ready = new Promise((resolve, reject) => {
        ws.addEventListener('open', resolve);
        ws.addEventListener('error', reject);
    });
    return {
        ready,
        on(method, hook) {
            const hooks = listeners.get(method) || [];
            hooks.push(hook);
            listeners.set(method, hooks);
        },
        send(method, params = {}, sessionId) {
            const messageId = ++id;
            const payload = { id: messageId, method, params };
            if (sessionId) payload.sessionId = sessionId;
            ws.send(JSON.stringify(payload));
            return new Promise((resolve, reject) => pending.set(messageId, { resolve, reject }));
        },
        close() {
            ws.close();
        },
    };
}

async function openPage(url) {
    const created = await fetch(`http://127.0.0.1:9333/json/new?${encodeURIComponent(url)}`, { method: 'PUT' });
    if (!created.ok) {
        throw new Error(`failed to open tab: ${created.status}`);
    }
    const target = await created.json();
    const browserVersion = await waitForJson('http://127.0.0.1:9333/json/version');
    const browser = connectSocket(browserVersion.webSocketDebuggerUrl);
    await browser.ready;
    const { sessionId } = await browser.send('Target.attachToTarget', { targetId: target.id, flatten: true });
    const pageErrors = [];
    const consoleMessages = [];
    browser.on('Runtime.exceptionThrown', (params) => {
        if (params.exceptionDetails) pageErrors.push(params.exceptionDetails.text || JSON.stringify(params.exceptionDetails));
    });
    browser.on('Runtime.consoleAPICalled', (params) => {
        const text = (params.args || []).map((arg) => arg.value ?? arg.description ?? '').join(' ');
        consoleMessages.push(text);
    });
    await browser.send('Runtime.enable', {}, sessionId);
    await browser.send('Page.enable', {}, sessionId);
    await browser.send('Page.navigate', { url }, sessionId);
    return {
        pageErrors,
        consoleMessages,
        async evaluate(expression) {
            const result = await browser.send('Runtime.evaluate', {
                expression,
                awaitPromise: true,
                returnByValue: true,
            }, sessionId);
            if (result.exceptionDetails) {
                throw new Error(result.exceptionDetails.text || JSON.stringify(result.exceptionDetails));
            }
            return result.result.value;
        },
        async close() {
            await fetch(`http://127.0.0.1:9333/json/close/${target.id}`);
            browser.close();
        },
    };
}

async function waitFor(page, expression, timeoutMs = 10000) {
    const started = Date.now();
    let last;
    while (Date.now() - started < timeoutMs) {
        last = await page.evaluate(expression);
        if (last) return last;
        await new Promise((resolve) => setTimeout(resolve, 100));
    }
    throw new Error(`timed out waiting for ${expression}; last=${JSON.stringify(last)}; console=${page.consoleMessages.slice(-8).join(' | ')}; errors=${page.pageErrors.join(' | ')}`);
}

function clickButton(label) {
    return `(() => {
        const nodes = [...document.querySelectorAll('button, .n-button, [role="button"]')];
        const buttons = nodes.map((node) => (node.innerText || '').replace(/\\s+/g, ' ').trim());
        const button = nodes.find((node) => {
            const text = (node.innerText || '').replace(/\\s+/g, ' ').trim();
            return text === ${JSON.stringify(label)} || text.endsWith(${JSON.stringify(label)});
        });
        if (!button) return { ok: false, buttons };
        button.click();
        return { ok: true, buttons };
    })()`;
}

function liveMarkupReport() {
    return `(() => {
        const imgs = [...document.querySelectorAll('img')].map((img) => img.outerHTML);
        const hosts = [...document.querySelectorAll('.mail-html')];
        const shadowImgs = hosts.flatMap((host) => host.shadowRoot ? [...host.shadowRoot.querySelectorAll('img')].map((img) => img.outerHTML) : []);
        let model = null;
        try { model = JSON.parse(sessionStorage.getItem('sendMailModel') || 'null'); } catch (error) { model = String(error); }
        return {
            xssFired: window.__xssFired === true,
            stolenJwt: window.__stolenJwt,
            stolenAdmin: window.__stolenAdmin,
            text: document.body.innerText,
            imgs,
            shadowImgs,
            content: model && model.content,
            contentType: model && model.contentType,
        };
    })()`;
}

describe('reply composer', { concurrency: 1 }, () => {
test('reply does not run text-part markup or expose the stored mailbox credential', async () => {
    const page = await openPage(`${baseUrl}/tests/reply-composer-xss/index.html?case=reply`);
    try {
        await waitFor(page, `(() => {
            const shadowText = [...document.querySelectorAll('.mail-html')].map((host) => host.shadowRoot ? host.shadowRoot.textContent : '').join('');
            const hasReply = [...document.querySelectorAll('button')].some((node) => (node.innerText || '').trim() === 'Reply');
            return (document.body.innerText.includes('harmless html body') || shadowText.includes('harmless html body')) && hasReply;
        })()`);
        const beforeReply = await page.evaluate(liveMarkupReport());
        assert.equal(beforeReply.xssFired, false, 'opening the mail ran markup from the text part before Reply');
        assert.equal(beforeReply.shadowImgs.length, 0, 'the harmless HTML part rendered an image from the text part');

        const replyClick = await page.evaluate(clickButton('Reply'));
        assert.equal(replyClick.ok, true, `Reply button was not found: ${JSON.stringify(replyClick.buttons)}`);
        await waitFor(page, `(() => {
            let model = null;
            try { model = JSON.parse(sessionStorage.getItem('sendMailModel') || 'null'); } catch (error) { model = null; }
            return window.__xssFired === true || (model && typeof model.content === 'string' && model.content.includes('quoted-marker'));
        })()`);
        // The rich-text editor parses the quote as soon as the send tab mounts.
        await new Promise((resolve) => setTimeout(resolve, 500));
        const afterEditor = await page.evaluate(liveMarkupReport());
        assert.equal(afterEditor.contentType, 'rich');
        assert.equal(afterEditor.xssFired, false, `reply composer ran text-part markup; stolenJwt=${afterEditor.stolenJwt}; stolenAdmin=${afterEditor.stolenAdmin}; content=${afterEditor.content}`);
        assert.equal(afterEditor.stolenJwt, null);
        assert.equal(afterEditor.stolenAdmin, null);

        let previewClick = await page.evaluate(clickButton('Preview'));
        if (!previewClick.ok) previewClick = await page.evaluate(clickButton('预览'));
        assert.equal(previewClick.ok, true, `Preview button was not found: ${JSON.stringify(previewClick.buttons)}; content=${afterEditor.content}`);
        await new Promise((resolve) => setTimeout(resolve, 500));
        const afterPreview = await page.evaluate(liveMarkupReport());

        assert.equal(afterPreview.xssFired, false, `preview ran text-part markup; stolenJwt=${afterPreview.stolenJwt}; content=${afterPreview.content}`);
        assert.equal(afterPreview.stolenJwt, null);
        assert.equal(afterPreview.stolenAdmin, null);
        assert.equal([...afterPreview.imgs, ...afterPreview.shadowImgs].some((html) => html.includes('onerror')), false, `live onerror image remained: ${afterPreview.imgs.concat(afterPreview.shadowImgs).join('\n')}`);
        assert.match(`${afterPreview.text}\n${afterPreview.content || ''}`, /quoted-marker/, 'the quoted text part was dropped instead of being shown as text');
    } finally {
        await page.close();
    }
});

test('forward preview does not run html-part markup', async () => {
    const page = await openPage(`${baseUrl}/tests/reply-composer-xss/index.html?case=forward`);
    try {
        await waitFor(page, `document.body.innerText.includes('plain text only') && document.body.innerText.includes('Forward')`);
        const beforeForward = await page.evaluate(liveMarkupReport());
        assert.equal(beforeForward.xssFired, false, 'text view of the mail ran the HTML part');

        const forwardClick = await page.evaluate(clickButton('Forward'));
        assert.equal(forwardClick.ok, true, `Forward button was not found: ${JSON.stringify(forwardClick.buttons)}`);
        await waitFor(page, `document.body.innerText.includes('Preview') || document.body.innerText.includes('预览')`);
        const beforePreview = await page.evaluate(liveMarkupReport());
        assert.equal(beforePreview.xssFired, false, 'forwarding into the HTML editor ran markup before Preview');
        assert.equal(beforePreview.contentType, 'html');
        assert.match(beforePreview.content || '', /forward-marker/);
        assert.match(beforePreview.content || '', /onerror/, 'forward dropped the HTML part before preview, so this does not exercise the raw HTML sink');

        let previewClick = await page.evaluate(clickButton('Preview'));
        if (!previewClick.ok) previewClick = await page.evaluate(clickButton('预览'));
        assert.equal(previewClick.ok, true, `Preview button was not found: ${JSON.stringify(previewClick.buttons)}`);
        await new Promise((resolve) => setTimeout(resolve, 500));
        const afterPreview = await page.evaluate(liveMarkupReport());

        assert.equal(afterPreview.xssFired, false, `forward preview ran HTML-part markup; stolenJwt=${afterPreview.stolenJwt}; stolenAdmin=${afterPreview.stolenAdmin}`);
        assert.equal(afterPreview.stolenJwt, null);
        assert.equal(afterPreview.stolenAdmin, null);
        assert.equal(afterPreview.imgs.some((html) => html.includes('onerror')), false);
        assert.match(afterPreview.text, /forward-marker/, 'the forwarded body text was dropped instead of being shown as text');
    } finally {
        await page.close();
    }
});

before(async () => {
    userDataDir = await mkdtemp(path.join(tmpdir(), 'reply-xss-chrome-'));
    await startServer();
    startChrome();
    await waitForJson('http://127.0.0.1:9333/json/version');
});

after(async () => {
    if (chrome) chrome.kill('SIGKILL');
    if (server) await server.close();
    await new Promise((resolve) => setTimeout(resolve, 200));
    if (userDataDir) await rm(userDataDir, { recursive: true, force: true }).catch(() => {});
});
});
