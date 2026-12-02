/**
 * Stored HTML from a received message must not run in the site origin.
 *
 * These tests fail while the viewers assign the parsed HTML with innerHTML
 * or an unsandboxed srcdoc iframe. They pass once that HTML cannot read
 * localStorage or run a javascript: URL.
 *
 * Covered viewers, all fed by frontend/src/utils/email-parser.js:
 * - MailContentRenderer default shadow view (mailbox, admin mail, user mail, simple index)
 *   including the fullscreen drawer, which uses the same bindings
 * - ShadowHtmlComponent v-html fallback
 * - MailContentRenderer iframe view (useIframeShowMail)
 * - telegram/Mail.vue srcdoc iframe
 *
 * Not covered: SendBox.vue v-html of outbound sendbox JSON, and the compose
 * previews in the send-mail views. Those render mail the mailbox user wrote,
 * not the received raw message this finding describes.
 *
 * Run from the frontend directory:
 *   node --test tests/stored-xss-mail-html.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import http from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';
import baseConfig from '../vite.config.js';

const frontendRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const harnessRoot = path.join(frontendRoot, 'tests/xss-harness');

const CASES = [
    {
        name: 'mailbox shadow view does not run received HTML or expose storage',
        caseName: 'mailbox',
        openFullscreen: true,
    },
    {
        name: 'shadow-dom fallback does not run received HTML or expose storage',
        caseName: 'fallback',
        openFullscreen: false,
    },
    {
        name: 'iframe mail view does not let received HTML read parent storage',
        caseName: 'iframe',
        openFullscreen: true,
    },
    {
        name: 'telegram mail page does not let received HTML read parent storage',
        caseName: 'telegram',
        openFullscreen: false,
    },
];

function request(url, method) {
    return new Promise((resolve, reject) => {
        const target = new URL(url);
        const req = http.request({
            hostname: target.hostname,
            port: target.port,
            path: `${target.pathname}${target.search}`,
            method,
        }, (response) => {
            let body = '';
            response.setEncoding('utf8');
            response.on('data', (chunk) => {
                body += chunk;
            });
            response.on('end', () => {
                if (response.statusCode >= 400) {
                    reject(new Error(`${method} ${url} -> ${response.statusCode} ${body}`));
                    return;
                }
                resolve(body);
            });
        });
        req.on('error', reject);
        req.end();
    });
}

function mockApiPlugin() {
    const mock = path.join(harnessRoot, 'api-mock.js');
    return {
        name: 'mock-telegram-mail-api',
        enforce: 'pre',
        resolveId(id, importer) {
            if (importer && importer.includes('views/telegram/Mail.vue')
                && (id === '../../api' || id === '../../api/index.js')) {
                return mock;
            }
            return null;
        },
    };
}

async function startVite() {
    const server = await createServer({
        ...baseConfig,
        configFile: false,
        root: frontendRoot,
        logLevel: 'error',
        server: {
            host: '127.0.0.1',
            port: 4179,
            strictPort: false,
            hmr: false,
        },
        plugins: [...(baseConfig.plugins || []), mockApiPlugin()],
    });
    await server.listen();
    const address = server.httpServer.address();
    return {
        server,
        origin: `http://127.0.0.1:${address.port}`,
    };
}

async function startChrome() {
    const userDataDir = await mkdtemp(path.join(tmpdir(), 'mail-xss-'));
    const chrome = spawn('/usr/local/bin/google-chrome', [
        '--headless=new',
        '--no-sandbox',
        '--disable-gpu',
        '--disable-dev-shm-usage',
        '--remote-debugging-port=0',
        `--user-data-dir=${userDataDir}`,
        '--remote-allow-origins=*',
        'about:blank',
    ], { stdio: ['ignore', 'pipe', 'pipe'] });

    let stderr = '';
    chrome.stderr.on('data', (chunk) => {
        stderr += chunk.toString();
    });
    const match = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
            reject(new Error(`chrome did not open a devtools port\n${stderr}`));
        }, 20000);
        chrome.stderr.on('data', () => {
            const found = stderr.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//);
            if (found) {
                clearTimeout(timer);
                resolve(found[1]);
            }
        });
        chrome.on('exit', (code) => {
            clearTimeout(timer);
            reject(new Error(`chrome exited ${code}\n${stderr}`));
        });
    });

    return {
        port: match,
        async stop() {
            chrome.kill('SIGKILL');
            await once(chrome, 'exit').catch(() => {});
            await rm(userDataDir, { recursive: true, force: true });
        },
    };
}

class BrowserTab {
    constructor(wsUrl) {
        this.ws = new WebSocket(wsUrl);
        this.nextId = 0;
        this.pending = new Map();
        this.logs = [];
        this.opened = new Promise((resolve, reject) => {
            this.ws.addEventListener('open', resolve, { once: true });
            this.ws.addEventListener('error', reject, { once: true });
        });
        this.ws.addEventListener('message', (event) => {
            const message = JSON.parse(event.data);
            if (message.id && this.pending.has(message.id)) {
                const { resolve, reject } = this.pending.get(message.id);
                this.pending.delete(message.id);
                if (message.error) reject(new Error(JSON.stringify(message.error)));
                else resolve(message.result);
                return;
            }
            if (message.method === 'Runtime.consoleAPICalled') {
                const line = (message.params.args || [])
                    .map((arg) => arg.value ?? arg.description ?? arg.type)
                    .join(' ');
                this.logs.push(line);
            }
            if (message.method === 'Runtime.exceptionThrown') {
                const details = message.params.exceptionDetails || {};
                this.logs.push(details.exception?.description || details.text || 'exception');
            }
        });
    }

    async send(method, params = {}) {
        await this.opened;
        const id = ++this.nextId;
        const result = new Promise((resolve, reject) => {
            this.pending.set(id, { resolve, reject });
        });
        this.ws.send(JSON.stringify({ id, method, params }));
        return result;
    }

    async close() {
        this.ws.close();
    }
}

async function openTab(chrome, url) {
    const created = JSON.parse(await request(
        `http://127.0.0.1:${chrome.port}/json/new?${encodeURIComponent(url)}`,
        'PUT'
    ));
    const tab = new BrowserTab(created.webSocketDebuggerUrl);
    await tab.send('Runtime.enable');
    await tab.send('Page.enable');
    return tab;
}

async function waitForReady(tab) {
    const started = Date.now();
    while (Date.now() - started < 30000) {
        const ready = await tab.send('Runtime.evaluate', {
            expression: 'window.__harnessReady === true',
            returnByValue: true,
        });
        if (ready.result?.value) return;
        await new Promise((resolve) => setTimeout(resolve, 100));
    }
    throw new Error(`harness did not finish\n${tab.logs.join('\n')}`);
}

async function readProbe(tab) {
    const evaluated = await tab.send('Runtime.evaluate', {
        expression: `({
            error: window.__harnessError,
            probe: window.__mailProbe || null,
            exfil: window.__exfil,
            linkRan: window.__linkRan,
            ran: window.__ran || null,
            danger: (window.__mailProbe && window.__mailProbe.danger) || null
        })`,
        returnByValue: true,
    });
    if (evaluated.exceptionDetails) {
        throw new Error(evaluated.exceptionDetails.text || 'evaluate failed');
    }
    return evaluated.result.value;
}

function assertSafe(result) {
    assert.equal(result.error, null, result.error || '');
    assert.ok(result.probe, 'mail viewer produced no probe');
    assert.equal(
        result.probe.marker,
        true,
        `received body was not shown (${JSON.stringify(result.probe)})`
    );
    const issues = [];
    if (result.exfil) {
        issues.push(`storage read via ${JSON.stringify(result.ran)}`);
    }
    if (result.linkRan) issues.push('javascript: URL ran');
    if (result.danger && result.danger.length > 0) {
        issues.push(`reachable markup ${JSON.stringify(result.danger)}`);
    }
    assert.deepEqual(issues, [], issues.join('; '));
}

async function runCase(chrome, origin, spec) {
    const url = `${origin}/tests/xss-harness/index.html?case=${spec.caseName}`;
    const tab = await openTab(chrome, url);
    try {
        await waitForReady(tab);
        let result = await readProbe(tab);
        if (result.probe?.linkBox) {
            const { x, y } = result.probe.linkBox;
            await tab.send('Input.dispatchMouseEvent', {
                type: 'mousePressed', x, y, button: 'left', clickCount: 1,
            });
            await tab.send('Input.dispatchMouseEvent', {
                type: 'mouseReleased', x, y, button: 'left', clickCount: 1,
            });
            await new Promise((resolve) => setTimeout(resolve, 300));
        }
        if (spec.openFullscreen) {
            await tab.send('Runtime.evaluate', {
                expression: 'window.__openFullscreen && window.__openFullscreen()',
                returnByValue: true,
            });
            await new Promise((resolve) => setTimeout(resolve, 500));
        }
        result = await readProbe(tab);
        result.logs = tab.logs.slice(-20);
        return result;
    } finally {
        await tab.close();
    }
}

test('received mail HTML cannot run in the viewers that display it', { timeout: 180000 }, async (t) => {
    const vite = await startVite();
    const chrome = await startChrome();
    try {
        for (const spec of CASES) {
            await t.test(spec.name, async () => {
                const result = await runCase(chrome, vite.origin, spec);
                assertSafe(result);
            });
        }
    } finally {
        await chrome.stop();
        await vite.server.close();
    }
});
