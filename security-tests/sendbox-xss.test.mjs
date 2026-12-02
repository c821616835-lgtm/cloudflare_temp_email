/**
 * Stored HTML in the outbox must not run in the admin or mailbox sendbox views.
 *
 * These checks fail while SendBox.vue assigns the saved body to innerHTML.
 * They pass once that body is sanitized before it is inserted, including the
 * legacy v1 shape the same view still parses.
 *
 * Left untested on purpose:
 * - frontend/src/views/index/SendMail.vue and frontend/src/views/admin/SendMail.vue
 *   preview the viewer's own draft. That is not another person's stored mail.
 * - frontend/src/components/ShadowHtmlComponent.vue renders received mail, a
 *   different screen from the sent-mail view.
 * - SMTP and the verified-address sender are not executed here. Both return
 *   to the same sendbox insert as the Resend path (worker/src/mails_api/send_mail_api.ts).
 *   The verified-address sender imports cloudflare:email, which this runtime
 *   does not provide. The browser checks render whatever that insert stored.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { chromium } from 'playwright-core'
import { createRequire } from 'node:module'
import { createServer } from '../frontend/node_modules/vite/dist/node/index.js'
import { Jwt } from '../worker/node_modules/hono/dist/utils/jwt/index.js'

const require = createRequire(import.meta.url)
const Module = require('node:module')
const resolveFilename = Module._resolveFilename
Module._resolveFilename = function resolveWithStubs(request, parent, isMain, options) {
  if (request === 'cloudflare:sockets') {
    return fileURLToPath(new URL('./cloudflare-sockets-stub.cjs', import.meta.url))
  }
  return resolveFilename.call(this, request, parent, isMain, options)
}

const worker = await import('../worker/src/worker.ts')

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const frontendDir = path.join(repoRoot, 'frontend')
const chromePath = '/usr/local/bin/google-chrome'

const JWT_SECRET = 'placeholder-jwt-secret'
const ADMIN_AUTH = 'placeholder-admin-auth'
const RESEND_TOKEN = 'placeholder-resend-token'
const ADDRESS = 'attacker@example.com'
const RECIPIENT = 'recipient@example.net'

const htmlBody = [
  '<b>outbox-marker</b>',
  '<img src="x" alt="probe" onerror="window.__outboxHandlerRan=true;window.__stolenAdminAuth=localStorage.getItem(\'adminAuth\')">',
  '<svg xmlns="http://www.w3.org/2000/svg" onload="window.__outboxHandlerRan=true;window.__stolenAdminAuth=localStorage.getItem(\'adminAuth\')"></svg>',
].join('')

const legacyBody = [
  '<b>legacy-marker</b>',
  '<img src="x" alt="probe" onerror="window.__outboxHandlerRan=true;window.__stolenAdminAuth=localStorage.getItem(\'adminAuth\')">',
].join('')

const plainBody = '<b>plain-marker</b><img src="x" onerror="window.__outboxHandlerRan=true">'

function createD1(db) {
  return {
    prepare(sql) {
      return {
        bind(...params) {
          const values = params.map((value) => (value === undefined ? null : value))
          const mapRow = (row) => {
            if (!row) return null
            const out = {}
            for (const [key, value] of Object.entries(row)) {
              out[key] = typeof value === 'bigint' ? Number(value) : value
            }
            return out
          }
          return {
            async run() {
              const result = db.prepare(sql).run(...values)
              return { success: true, meta: { changes: Number(result.changes) } }
            },
            async all() {
              return { results: db.prepare(sql).all(...values).map(mapRow) }
            },
            async first(column) {
              const row = mapRow(db.prepare(sql).get(...values))
              if (!row) return null
              if (column) {
                const value = row[column]
                return value === undefined ? null : value
              }
              return row
            },
          }
        },
      }
    },
  }
}

function openDatabase() {
  const db = new DatabaseSync(':memory:')
  db.exec(readFileSync(path.join(repoRoot, 'db/schema.sql'), 'utf8'))
  db.prepare(
    'INSERT INTO address_sender (address, balance, enabled) VALUES (?, ?, ?)'
  ).run(ADDRESS, 5, 1)
  return db
}

const env = {
  DB: null,
  JWT_SECRET,
  DOMAINS: ['example.com'],
  ADMIN_PASSWORDS: [ADMIN_AUTH],
  RESEND_TOKEN,
  DEFAULT_LANG: 'en',
}

let apiServer
let apiBase
let vite
let browser
let mailboxToken
let resendBodies

const realFetch = globalThis.fetch
globalThis.fetch = async (input, init) => {
  const href = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
  if (href.startsWith('https://api.resend.com/')) {
    const body = JSON.parse(init.body)
    resendBodies.push(body)
    return new Response(JSON.stringify({ id: 'email_test' }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })
  }
  return realFetch(input, init)
}

function nodeRequestToFetch(req) {
  return new Promise((resolve, reject) => {
    const chunks = []
    req.on('data', (chunk) => chunks.push(chunk))
    req.on('error', reject)
    req.on('end', () => {
      const raw = Buffer.concat(chunks)
      const headers = new Headers()
      for (const [key, value] of Object.entries(req.headers)) {
        if (Array.isArray(value)) {
          for (const item of value) headers.append(key, item)
        } else if (value != null) {
          headers.set(key, value)
        }
      }
      const url = new URL(req.url, apiBase)
      const method = req.method || 'GET'
      const request = new Request(url, {
        method,
        headers,
        body: method === 'GET' || method === 'HEAD' ? undefined : raw,
      })
      resolve(request)
    })
  })
}

async function callApi(request) {
  return worker.default.fetch(request, env, {})
}

async function sendMail(content, isHtml, subject) {
  const response = await callApi(new Request(`${apiBase}/api/send_mail`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${mailboxToken}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({
      from_name: '',
      to_name: '',
      to_mail: RECIPIENT,
      subject,
      is_html: isHtml,
      content,
    }),
  }))
  const text = await response.text()
  assert.equal(response.status, 200, text)
  return JSON.parse(text)
}

async function adminSendbox() {
  const response = await callApi(new Request(`${apiBase}/admin/sendbox?limit=20&offset=0`, {
    headers: { 'x-admin-auth': ADMIN_AUTH },
  }))
  const text = await response.text()
  assert.equal(response.status, 200, text)
  return JSON.parse(text)
}

async function resetMailbox() {
  env.DB = createD1(openDatabase())
  resendBodies = []
}

function installStorage(context) {
  return context.addInitScript(({ adminAuth, token }) => {
    localStorage.setItem('adminAuth', adminAuth)
    localStorage.setItem('jwt', token)
  }, { adminAuth: ADMIN_AUTH, token: mailboxToken })
}

async function openView(view, viewport) {
  const context = await browser.newContext({ viewport })
  await installStorage(context)
  const page = await context.newPage()
  const errors = []
  page.on('pageerror', (error) => errors.push(String(error)))
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push(message.text())
  })
  const response = page.waitForResponse((item) => {
    return item.url().includes(view === 'user' ? '/api/sendbox' : '/admin/sendbox')
      && item.request().method() === 'GET'
  })
  const origin = vite.resolvedUrls.local[0]
  await page.goto(`${origin}security-harness/index.html?view=${view}`)
  const list = await response
  assert.equal(list.status(), 200, await list.text())
  return { context, page, errors }
}

async function handlerState(page) {
  await page.waitForTimeout(400)
  return page.evaluate(() => {
    const flags = []
    const visit = (root) => {
      const elements = root.querySelectorAll ? root.querySelectorAll('*') : []
      for (const el of elements) {
        for (const attr of el.attributes) {
          if (attr.name === 'onerror' || attr.name === 'onload') {
            flags.push(`${el.tagName.toLowerCase()}[${attr.name}]`)
          }
        }
        if (el.shadowRoot) visit(el.shadowRoot)
      }
    }
    visit(document)
    return {
      ran: window.__outboxHandlerRan === true,
      stoleAdminAuth: typeof window.__stolenAdminAuth === 'string' && window.__stolenAdminAuth.length > 0,
      handlerAttributes: flags,
    }
  })
}

function assertSafe(state, label) {
  assert.equal(state.ran, false, `${label}: saved HTML event handler ran`)
  assert.equal(state.stoleAdminAuth, false, `${label}: saved HTML read the adminAuth storage key`)
  assert.deepEqual(state.handlerAttributes, [], `${label}: saved HTML kept an event-handler attribute`)
}

test.before(async () => {
  await resetMailbox()
  mailboxToken = await Jwt.sign({ address: ADDRESS }, JWT_SECRET, 'HS256')

  apiServer = http.createServer(async (req, res) => {
    try {
      const request = await nodeRequestToFetch(req)
      const response = await callApi(request)
      res.statusCode = response.status
      response.headers.forEach((value, key) => {
        if (key === 'content-encoding' || key === 'transfer-encoding') return
        res.setHeader(key, value)
      })
      res.end(Buffer.from(await response.arrayBuffer()))
    } catch (error) {
      res.statusCode = 500
      res.end(String(error && error.stack ? error.stack : error))
    }
  })
  await new Promise((resolve) => apiServer.listen(0, '127.0.0.1', resolve))
  const address = apiServer.address()
  apiBase = `http://127.0.0.1:${address.port}`
  process.env.VITE_API_BASE = apiBase
  process.env.npm_package_version = process.env.npm_package_version || 'test'

  vite = await createServer({
    configFile: path.join(frontendDir, 'vite.config.js'),
    root: frontendDir,
    server: {
      host: '127.0.0.1',
      port: 0,
      fs: { allow: [repoRoot] },
    },
  })
  await vite.listen()

  browser = await chromium.launch({
    executablePath: chromePath,
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  })
})

test.after(async () => {
  globalThis.fetch = realFetch
  if (browser) await browser.close()
  if (vite) await vite.close()
  if (apiServer) await new Promise((resolve) => apiServer.close(resolve))
})

test('send API stores the HTML body and the unfiltered admin list returns the newest row first', async () => {
  await resetMailbox()
  await sendMail('<b>older-marker</b>', true, 'older-subject')
  await sendMail(htmlBody, true, 'outbox-subject')

  assert.equal(resendBodies.length, 2)
  assert.equal(resendBodies[1].html, htmlBody)
  assert.equal(resendBodies[1].text, undefined)

  const listed = await adminSendbox()
  assert.equal(listed.results.length, 2)
  assert.equal(listed.results[0].address, ADDRESS)
  const stored = JSON.parse(listed.results[0].raw)
  assert.equal(stored.version, 'v2')
  assert.equal(stored.is_html, true)
  assert.equal(stored.content, htmlBody)
  assert.equal(stored.subject, 'outbox-subject')

  const owner = await callApi(new Request(`${apiBase}/api/sendbox?limit=20&offset=0`, {
    headers: { authorization: `Bearer ${mailboxToken}` },
  }))
  const ownerBody = await owner.json()
  assert.equal(owner.status, 200)
  assert.equal(JSON.parse(ownerBody.results[0].raw).content, htmlBody)
})

test('desktop admin outbox renders the newest saved HTML without running it', async () => {
  await resetMailbox()
  await sendMail(htmlBody, true, 'outbox-subject')
  const { context, page, errors } = await openView('admin', { width: 1280, height: 800 })
  try {
    await page.getByText('outbox-marker').waitFor({ timeout: 5000 })
    assertSafe(await handlerState(page), 'desktop admin outbox')
    assert.equal(errors.filter((line) => line.includes('Failed to fetch')).length, 0)
  } finally {
    await context.close()
  }
})

test('mobile admin outbox renders saved HTML after the row is opened without running it', async () => {
  await resetMailbox()
  await sendMail(htmlBody, true, 'outbox-subject')
  const { context, page } = await openView('admin', { width: 390, height: 800 })
  try {
    const beforeClick = await handlerState(page)
    assert.equal(beforeClick.ran, false)
    await page.getByText('outbox-subject').click()
    await page.getByText('outbox-marker').waitFor({ timeout: 5000 })
    assertSafe(await handlerState(page), 'mobile admin outbox')
  } finally {
    await context.close()
  }
})

test('mailbox sendbox view renders the saved HTML without running it', async () => {
  await resetMailbox()
  await sendMail(htmlBody, true, 'outbox-subject')
  const { context, page } = await openView('user', { width: 1280, height: 800 })
  try {
    await page.getByText('outbox-marker').waitFor({ timeout: 5000 })
    assertSafe(await handlerState(page), 'mailbox sendbox')
  } finally {
    await context.close()
  }
})

test('plain text outbox bodies stay text', async () => {
  await resetMailbox()
  await sendMail(plainBody, false, 'plain-subject')
  const { context, page } = await openView('admin', { width: 1280, height: 800 })
  try {
    await page.getByText('plain-marker', { exact: false }).waitFor({ timeout: 5000 })
    const images = await page.locator('img').count()
    assert.equal(images, 0)
    assertSafe(await handlerState(page), 'plain text outbox')
  } finally {
    await context.close()
  }
})

test('legacy v1 outbox rows do not run saved HTML', async () => {
  await resetMailbox()
  const sqlite = openDatabase()
  env.DB = createD1(sqlite)
  sqlite.prepare('INSERT INTO sendbox (address, raw) VALUES (?, ?)').run(ADDRESS, JSON.stringify({
    subject: 'legacy-subject',
    personalizations: [{ to: [{ email: RECIPIENT }] }],
    content: [{ type: 'text/html', value: legacyBody }],
  }))
  const { context, page } = await openView('admin', { width: 1280, height: 800 })
  try {
    await page.getByText('legacy-marker').waitFor({ timeout: 5000 })
    assertSafe(await handlerState(page), 'legacy v1 outbox')
  } finally {
    await context.close()
  }
})
