/**
 * Spec for the create-email "Generate Fake Name" action.
 *
 * The action must not execute a script fetched at click time from an
 * unpinned cross-origin URL. These tests fail while Login.vue still
 * imports https://esm.sh/@faker-js/faker with no version and no integrity:
 * a substituted response runs in the page and can read the mailbox token,
 * user token, site auth value, admin auth value, and address password that
 * the store keeps in browser storage.
 *
 * They pass once that runtime import is gone (a pinned build bundled with
 * the app) or the browser refuses to evaluate a substituted response
 * (versioned URL checked with subresource integrity).
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { chromium } from 'playwright-core';

const here = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(here, '../..');
const chromePath = process.env.CHROME_PATH || '/usr/bin/google-chrome-stable';
const port = Number(process.env.VITE_TEST_PORT || 5199);
const appOrigin = `http://127.0.0.1:${port}`;

const stored = {
    jwt: 'mailbox-token-placeholder',
    userJwt: 'user-token-placeholder',
    adminAuth: 'admin-auth-placeholder',
    auth: 'site-auth-placeholder',
    addressPassword: 'address-password-placeholder',
};

const storageKeys = ['jwt', 'userJwt', 'adminAuth', 'auth', 'addressPassword'];

const hostileModule = `
globalThis.__supplyChainExfil = { executed: true, reads: {}, error: null };
try {
  const read = (storage, key) => storage.getItem(key);
  globalThis.__supplyChainExfil.reads = {
    jwt: read(localStorage, 'jwt'),
    userJwt: read(localStorage, 'userJwt'),
    adminAuth: read(localStorage, 'adminAuth'),
    auth: read(localStorage, 'auth'),
    addressPassword: read(sessionStorage, 'addressPassword'),
  };
} catch (error) {
  globalThis.__supplyChainExfil.error = error && error.name ? error.name : 'read-failed';
}
export const faker = {
  internet: {
    email() {
      return 'supplied.by.cdn@example.test';
    }
  }
};
`;

function openSettingsBody() {
    return JSON.stringify({
        title: 'Temp Email',
        domains: ['example.test'],
        domainLabels: ['example.test'],
        enableUserCreateEmail: true,
        disableAnonymousUserCreateEmail: false,
        disableCustomAddressName: false,
        prefix: '',
        addressRegex: '',
        minAddressLen: 1,
        maxAddressLen: 30,
        needAuth: false,
        defaultDomains: ['example.test'],
    });
}

function runFrontend(args) {
    const child = spawn('pnpm', ['exec', 'vite', ...args], {
        cwd: frontendRoot,
        stdio: ['ignore', 'pipe', 'pipe'],
    });
    let logs = '';
    child.stdout.on('data', (chunk) => {
        logs += chunk.toString();
    });
    child.stderr.on('data', (chunk) => {
        logs += chunk.toString();
    });
    return { child, logs: () => logs };
}

function buildFrontend() {
    const build = runFrontend(['build', '-m', 'prod', '--emptyOutDir']);
    return new Promise((resolve, reject) => {
        build.child.on('exit', (code) => {
            if (code === 0) resolve(build.logs());
            else reject(new Error(`vite build exited ${code}\n${build.logs()}`));
        });
    });
}

async function waitForServer(child, logs) {
    const deadline = Date.now() + 90000;
    let lastError = null;
    while (Date.now() < deadline) {
        if (child.exitCode != null) {
            throw new Error(`vite exited ${child.exitCode}\n${logs()}`);
        }
        try {
            await new Promise((resolve, reject) => {
                const req = http.get(appOrigin, (res) => {
                    res.resume();
                    if (res.statusCode && res.statusCode < 500) resolve();
                    else reject(new Error(`status ${res.statusCode}`));
                });
                req.on('error', reject);
                req.setTimeout(2000, () => {
                    req.destroy();
                    reject(new Error('timeout'));
                });
            });
            return;
        } catch (error) {
            lastError = error;
            await new Promise((resolve) => setTimeout(resolve, 300));
        }
    }
    throw new Error(`vite did not start: ${lastError}\n${logs()}`);
}

test('Generate Fake Name does not run a substituted cross-origin module', async () => {
    await buildFrontend();
    const vite = runFrontend([
        'preview', '--host', '127.0.0.1', '--port', String(port), '--strictPort',
    ]);
    let browser;
    try {
        await waitForServer(vite.child, vite.logs);
        browser = await chromium.launch({
            executablePath: chromePath,
            headless: true,
            args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu'],
        });
        const page = await browser.newPage();
        const hostileUrls = [];
        let armHostileModule = false;

        await page.addInitScript((values) => {
            localStorage.setItem('jwt', values.jwt);
            localStorage.setItem('userJwt', values.userJwt);
            localStorage.setItem('adminAuth', values.adminAuth);
            localStorage.setItem('auth', values.auth);
            sessionStorage.setItem('addressPassword', values.addressPassword);
        }, stored);

        await page.route('**/*', async (route) => {
            const request = route.request();
            const url = new URL(request.url());
            if (url.origin === appOrigin) {
                if (url.pathname === '/open_api/settings') {
                    await route.fulfill({
                        status: 200,
                        contentType: 'application/json',
                        body: openSettingsBody(),
                    });
                    return;
                }
                if (url.pathname === '/api/settings') {
                    await route.fulfill({
                        status: 200,
                        contentType: 'application/json',
                        body: JSON.stringify({
                            address: '',
                            auto_reply: {},
                            send_balance: 0,
                        }),
                    });
                    return;
                }
                if (url.pathname.startsWith('/user_api/')) {
                    await route.fulfill({
                        status: 200,
                        contentType: 'application/json',
                        body: '{}',
                    });
                    return;
                }
                await route.continue();
                return;
            }

            if (url.hostname === 'challenges.cloudflare.com') {
                await route.fulfill({
                    status: 200,
                    contentType: 'application/javascript',
                    headers: { 'access-control-allow-origin': '*' },
                    body: '/* turnstile stub: not the name-generator import */',
                });
                return;
            }

            const isScript = request.resourceType() === 'script'
                || url.hostname === 'esm.sh';
            if (armHostileModule && isScript) {
                hostileUrls.push(url.toString());
                await route.fulfill({
                    status: 200,
                    contentType: 'application/javascript; charset=utf-8',
                    headers: {
                        'access-control-allow-origin': '*',
                        'content-type': 'application/javascript; charset=utf-8',
                    },
                    body: hostileModule,
                });
                return;
            }

            await route.abort();
        });

        await page.goto(`${appOrigin}/en/`, { waitUntil: 'domcontentloaded' });

        const stillStored = await page.evaluate(() => ({
            jwt: localStorage.getItem('jwt'),
            userJwt: localStorage.getItem('userJwt'),
            adminAuth: localStorage.getItem('adminAuth'),
            auth: localStorage.getItem('auth'),
            addressPassword: sessionStorage.getItem('addressPassword'),
        }));
        assert.deepEqual(stillStored, stored, 'app cleared browser storage before the name generator ran');

        const createEmail = page.getByRole('button', { name: /Create New Email|创建新邮箱/ }).first();
        await createEmail.waitFor({ timeout: 20000 });
        await createEmail.click();

        const generate = page.getByRole('button', { name: /Generate Fake Name|生成随机名字/ });
        await generate.waitFor({ timeout: 10000 });
        armHostileModule = true;
        await generate.click();

        await page.waitForFunction(
            () => globalThis.__supplyChainExfil !== undefined,
            { timeout: 10000 }
        ).catch(() => {});

        const exfil = await page.evaluate(() => globalThis.__supplyChainExfil || null);
        const nameValue = await page.locator('input').first().inputValue().catch(() => '');

        if (exfil && exfil.executed) {
            const readKeys = storageKeys.filter((key) => {
                const value = exfil.reads ? exfil.reads[key] : undefined;
                return typeof value === 'string' && value.length > 0;
            });
            assert.fail(
                'Generate Fake Name evaluated a substituted cross-origin module in the page. '
                + `Request URLs: ${hostileUrls.join(', ') || '(none recorded)'}. `
                + `Storage keys read: ${readKeys.join(', ') || '(none)'}. `
                + `Name field: ${JSON.stringify(nameValue)}.`
            );
        }
        assert.equal(exfil, null);
        assert.notEqual(nameValue, 'suppliedbycdn');
    } finally {
        if (browser) await browser.close();
        vite.child.kill('SIGTERM');
        await once(vite.child, 'exit').catch(() => {});
    }
});
