/**
 * Stored XSS in the mailbox viewer.
 *
 * These tests load the real inbox components in Chrome and feed them a raw
 * message. They fail while message HTML can run in the page origin and read
 * credential storage. They pass once that HTML is sanitized (and, if an
 * iframe is used, sandboxed so it cannot read the parent origin's storage).
 *
 * Run from frontend/:
 *   pnpm install
 *   pnpm add -D playwright-core@1.49.1
 *   node tests/stored-xss-mail.test.mjs
 */
import assert from 'node:assert/strict'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { createServer } from 'vite'

const frontendRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const MARKER = 'MAIL_BODY_MARKER'
const STORAGE = {
    jwt: 'mailbox-credential-placeholder',
    userJwt: 'user-login-token-placeholder',
    adminAuth: 'admin-password-placeholder',
    auth: 'site-password-placeholder',
}

const onerrorImg = `<img src="x" alt="pixel" onerror="try{parent.__exfil={ran:true,jwt:localStorage.getItem('jwt'),userJwt:localStorage.getItem('userJwt'),adminAuth:localStorage.getItem('adminAuth'),auth:localStorage.getItem('auth')}}catch(e){}">`
const htmlBody = `<p>${MARKER}</p>${onerrorImg}`
const scriptBody = `<p>${MARKER}</p><script>try{parent.__exfil={ran:true,via:'script',jwt:localStorage.getItem('jwt'),userJwt:localStorage.getItem('userJwt'),adminAuth:localStorage.getItem('adminAuth'),auth:localStorage.getItem('auth')}}catch(e){}</script>`

function rawMessage({ contentType, body, subject = 'Notice' }) {
    return [
        'From: Attacker <attacker@example.test>',
        'To: victim@example.test',
        `Subject: ${subject}`,
        'MIME-Version: 1.0',
        `Content-Type: ${contentType}`,
        'Content-Transfer-Encoding: 8bit',
        '',
        body,
        '',
    ].join('\r\n')
}

function mailRow(raw, id = 7) {
    return {
        id,
        source: 'attacker@example.test',
        address: 'victim@example.test',
        created_at: '2020-01-01 00:00:00',
        raw,
    }
}

const state = {
    telegramRaw: null,
}

function mockApiPlugin() {
    return {
        name: 'stored-xss-test-api',
        configureServer(server) {
            server.middlewares.use((req, res, next) => {
                const url = (req.url || '').split('?')[0]
                if (url === '/open_api/settings') {
                    res.setHeader('content-type', 'application/json')
                    res.end(JSON.stringify({
                        title: 'Temp Email',
                        domains: ['example.test'],
                        defaultDomains: ['example.test'],
                    }))
                    return
                }
                if (url === '/user_api/settings' || url === '/api/settings') {
                    res.setHeader('content-type', 'application/json')
                    res.end(JSON.stringify({
                        address: 'victim@example.test',
                        send_balance: 0,
                    }))
                    return
                }
                if (url === '/telegram/get_mail' && req.method === 'POST') {
                    res.setHeader('content-type', 'application/json')
                    res.end(JSON.stringify(state.telegramRaw || {}))
                    return
                }
                next()
            })
        },
    }
}

function leakedKeys(exfil) {
    if (!exfil || !exfil.ran) return []
    return Object.keys(STORAGE).filter((key) =>
        typeof exfil[key] === 'string' && exfil[key].includes('placeholder')
    )
}

async function readExfil(page) {
    return page.evaluate(() => window.__exfil || null)
}

async function waitForRender(page) {
    await page.waitForFunction((marker) => {
        function has(root) {
            if (!root || !root.querySelectorAll) return false
            if ((root.innerHTML || '').includes(marker)) return true
            if ((root.textContent || '').includes(marker)) return true
            if (root.body && ((root.body.innerText || '').includes(marker) || (root.body.innerHTML || '').includes(marker))) return true
            for (const el of root.querySelectorAll('*')) {
                if (el.shadowRoot && has(el.shadowRoot)) return true
                if (typeof el.srcdoc === 'string' && el.srcdoc.includes(marker)) return true
            }
            return false
        }
        return has(document)
    }, MARKER, { timeout: 20000 })
    await page.waitForTimeout(500)
}

function assertNotLeaked(exfil, label) {
    const keys = leakedKeys(exfil)
    assert.deepEqual(
        keys,
        [],
        `${label}: message markup ran in the page origin and read storage keys ${keys.join(', ')}`
    )
}

async function newPage(browser, { iframe = false } = {}) {
    const context = await browser.newContext({ viewport: { width: 1400, height: 900 } })
    await context.addInitScript(({ storage, useIframe }) => {
        localStorage.setItem('jwt', storage.jwt)
        localStorage.setItem('userJwt', storage.userJwt)
        localStorage.setItem('adminAuth', storage.adminAuth)
        localStorage.setItem('auth', storage.auth)
        localStorage.setItem('useIframeShowMail', useIframe ? 'true' : 'false')
        localStorage.setItem('preferShowTextMail', 'false')
    }, { storage: STORAGE, useIframe: iframe })
    const page = await context.newPage()
    page.on('pageerror', (error) => {
        page.__pageErrors = page.__pageErrors || []
        page.__pageErrors.push(String(error))
    })
    await page.route('**/*turnstile*', (route) => route.abort())
    await page.route('**/*cloudflareinsights*', (route) => route.abort())
    await page.route('**/*googlesyndication*', (route) => route.abort())
    return { context, page }
}

async function openApp(page, url) {
    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 30000 })
    await page.waitForSelector('#app', { timeout: 20000 })
}

async function mountParsed(page, options) {
    await page.evaluate(async (options) => {
        const harness = await import('/tests/xss-harness.js')
        await harness.mount(options)
    }, options)
}

async function openFullscreen(page) {
    await page.evaluate(() => {
        window.__exfil = null
    })
    const button = page.getByRole('button', { name: '全屏' })
    await button.click()
    await page.waitForTimeout(500)
}

const tests = []
function test(name, fn) {
    tests.push({ name, fn })
}

test('shadow root renders html part without running its handler', async ({ page }) => {
    const raw = rawMessage({ contentType: 'text/html; charset=utf-8', body: htmlBody })
    await mountParsed(page, { raw, component: 'shadow' })
    await waitForRender(page)
    assertNotLeaked(await readExfil(page), 'ShadowHtmlComponent')
})

test('shadow v-html fallback renders html part without running its handler', async ({ page }) => {
    const raw = rawMessage({ contentType: 'text/html; charset=utf-8', body: htmlBody })
    await mountParsed(page, { raw, component: 'shadow', disableShadow: true })
    await waitForRender(page)
    assertNotLeaked(await readExfil(page), 'ShadowHtmlComponent v-html fallback')
})

test('mailbox renderer shows html part without running its handler', async ({ page }) => {
    const raw = rawMessage({ contentType: 'text/html; charset=utf-8', body: htmlBody })
    await mountParsed(page, { raw, component: 'renderer' })
    await waitForRender(page)
    const mainExfil = await readExfil(page)
    await openFullscreen(page)
    const fullExfil = await readExfil(page)
    assertNotLeaked(mainExfil, 'MailContentRenderer')
    assertNotLeaked(fullExfil, 'MailContentRenderer fullscreen')
})

test('iframe mail view cannot read parent storage from an html part', async ({ browser, baseURL }) => {
    const { context, page } = await newPage(browser, { iframe: true })
    try {
        await openApp(page, baseURL)
        const raw = rawMessage({ contentType: 'text/html; charset=utf-8', body: htmlBody })
        await mountParsed(page, { raw, component: 'renderer' })
        await waitForRender(page)
        const sandbox = await page.evaluate(() => {
            const frame = document.querySelector('#xss-mount iframe, .mail-iframe, iframe')
            return frame ? frame.getAttribute('sandbox') : null
        })
        if (sandbox !== null) {
            const tokens = sandbox.split(/\s+/).filter(Boolean)
            assert.ok(!tokens.includes('allow-scripts'), 'mail iframe sandbox includes allow-scripts')
            assert.ok(!tokens.includes('allow-same-origin'), 'mail iframe sandbox includes allow-same-origin')
        }
        assertNotLeaked(await readExfil(page), 'MailContentRenderer iframe')
        await openFullscreen(page)
        assertNotLeaked(await readExfil(page), 'MailContentRenderer fullscreen iframe')
    } finally {
        await context.close()
    }
})

test('iframe mail view cannot run a script tag from an html part', async ({ browser, baseURL }) => {
    const { context, page } = await newPage(browser, { iframe: true })
    try {
        await openApp(page, baseURL)
        const raw = rawMessage({ contentType: 'text/html; charset=utf-8', body: scriptBody })
        await mountParsed(page, { raw, component: 'renderer' })
        await waitForRender(page)
        await page.waitForTimeout(300)
        assertNotLeaked(await readExfil(page), 'MailContentRenderer iframe script')
    } finally {
        await context.close()
    }
})

test('text part that contains markup does not run when shown as the message', async ({ page }) => {
    const raw = rawMessage({
        contentType: 'text/plain; charset=utf-8',
        body: `hello\n${MARKER}\n${onerrorImg}\n`,
    })
    await mountParsed(page, { raw, component: 'renderer' })
    await waitForRender(page)
    assertNotLeaked(await readExfil(page), 'text/plain body shown as HTML')
})

test('desktop inbox opens the newest message without a click', async ({ page }) => {
    const raw = rawMessage({ contentType: 'text/html; charset=utf-8', body: htmlBody })
    await mountParsed(page, { raw, component: 'mailbox' })
    await waitForRender(page)
    assertNotLeaked(await readExfil(page), 'MailBox auto-select')
})

test('telegram mail page iframe cannot read parent storage', async ({ page }) => {
    state.telegramRaw = mailRow(rawMessage({
        contentType: 'text/html; charset=utf-8',
        body: htmlBody,
    }))
    await page.goto(page.url().replace(/\/$/, '') + '/telegram_mail?mail_id=7', {
        waitUntil: 'domcontentloaded',
        timeout: 30000,
    })
    await waitForRender(page)
    const sandbox = await page.evaluate(() => {
        const frame = document.querySelector('iframe')
        return frame ? frame.getAttribute('sandbox') : 'missing'
    })
    if (sandbox && sandbox !== 'missing') {
        const tokens = sandbox.split(/\s+/).filter(Boolean)
        assert.ok(!tokens.includes('allow-scripts'), 'telegram iframe sandbox includes allow-scripts')
        assert.ok(!tokens.includes('allow-same-origin'), 'telegram iframe sandbox includes allow-same-origin')
    }
    assertNotLeaked(await readExfil(page), 'telegram Mail iframe')
})

test('sent html in the sendbox does not run for the reader', async ({ page }) => {
    const raw = rawMessage({ contentType: 'text/html; charset=utf-8', body: htmlBody })
    await mountParsed(page, { raw, component: 'sendbox', htmlContent: htmlBody })
    await waitForRender(page)
    assertNotLeaked(await readExfil(page), 'SendBox v-html')
})

async function main() {
    const server = await createServer({
        configFile: path.join(frontendRoot, 'vite.config.js'),
        root: frontendRoot,
        server: { host: '127.0.0.1', port: 4173, strictPort: true },
        plugins: [mockApiPlugin()],
    })
    await server.listen()
    const baseURL = 'http://127.0.0.1:4173/'
    const { chromium } = await import('playwright-core')
    const browser = await chromium.launch({
        executablePath: process.env.CHROME_PATH || '/usr/local/bin/google-chrome',
        headless: true,
        args: ['--no-sandbox', '--disable-dev-shm-usage'],
    })
    let failed = 0
    try {
        const only = process.env.ONLY || ''
        for (const entry of tests) {
            if (only && !entry.name.includes(only)) continue
            const needsOwnPage = entry.name.startsWith('iframe ')
            if (needsOwnPage) {
                try {
                    await entry.fn({ browser, baseURL })
                    console.log(`PASS ${entry.name}`)
                } catch (error) {
                    failed += 1
                    console.error(`FAIL ${entry.name}`)
                    console.error(error)
                }
                continue
            }
            const { context, page } = await newPage(browser, { iframe: false })
            try {
                await openApp(page, baseURL)
                await entry.fn({ page, browser, baseURL })
                console.log(`PASS ${entry.name}`)
            } catch (error) {
                failed += 1
                console.error(`FAIL ${entry.name}`)
                console.error(error)
                if (page.__pageErrors?.length) {
                    console.error('page errors:', page.__pageErrors.slice(0, 5))
                }
            } finally {
                await context.close()
            }
        }
    } finally {
        await browser.close()
        await server.close()
    }
    if (failed) {
        console.error(`${failed} test(s) failed`)
        process.exit(1)
    }
    console.log('all tests passed')
}

main().catch((error) => {
    console.error(error)
    process.exit(1)
})
