import { flushPromises } from '@vue/test-utils'
import { createApp, h, nextTick } from 'vue'
import { createHead } from '@unhead/vue'
import { NMessageProvider } from 'naive-ui'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const request = vi.hoisted(() => vi.fn(async () => ({
    status: 200,
    data: { domains: ['example.com'], domainLabels: ['example.com'] },
})))

vi.mock('axios', () => ({
    default: {
        create: () => ({ request }),
    },
}))

vi.mock('../src/utils/fingerprint', () => ({
    getFingerprint: async () => 'fingerprint-placeholder',
}))

vi.mock('vue-clipboard3', () => ({
    default: () => ({ toClipboard: async () => {} }),
}))

import App from '../src/App.vue'
import i18n from '../src/i18n'
import { api } from '../src/api/index.js'
import router from '../src/router/index.js'
import { useGlobalState } from '../src/store/index.js'
import AddressBar from '../src/views/index/AddressBar.vue'
import CreateAccount from '../src/views/admin/CreateAccount.vue'

// Obvious placeholder. This stands in for the mailbox bearer credential.
const CREDENTIAL = 'mailbox-credential-placeholder'

const THIRD_PARTY_SCRIPT = /cloudflareinsights\.com|googlesyndication\.com/

function browserUrl() {
    return window.location.href
}

function findSetupState(vnode, componentName) {
    const stack = [vnode]
    const seen = new Set()
    while (stack.length) {
        const node = stack.pop()
        if (!node || seen.has(node)) continue
        seen.add(node)
        const component = node.component
        const name = component?.type?.__name || component?.type?.name
        if (component?.setupState && name === componentName) return component.setupState
        if (component?.subTree) stack.push(component.subTree)
        const children = node.children
        if (Array.isArray(children)) stack.push(...children)
        else if (children && typeof children === 'object') stack.push(children)
    }
    return null
}

function assertCredentialNotInBrowserUrl() {
    expect(browserUrl()).not.toContain(CREDENTIAL)
    expect(browserUrl()).not.toMatch(/[?&]jwt=/)
    expect(router.currentRoute.value.fullPath).not.toContain(CREDENTIAL)
    expect(router.currentRoute.value.query.jwt).toBeUndefined()
}

function installScriptObserver() {
    const sightings = []
    const note = (node) => {
        if (!node || node.nodeType !== 1) return
        const src = node.getAttribute?.('src') || node.src || ''
        if (THIRD_PARTY_SCRIPT.test(String(src))) {
            sightings.push({ src: String(src), href: browserUrl() })
        }
    }
    const observer = new MutationObserver((records) => {
        for (const record of records) {
            if (record.type === 'attributes') note(record.target)
            for (const node of record.addedNodes) {
                note(node)
                if (node.querySelectorAll) node.querySelectorAll('script').forEach(note)
            }
        }
    })
    observer.observe(document.documentElement, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ['src'],
    })
    return { sightings, observer }
}

describe('mailbox credential disclosure through the auto-login URL', () => {
    beforeEach(async () => {
        localStorage.clear()
        sessionStorage.clear()
        document.body.innerHTML = '<div id="app"></div>'
        document.head.querySelectorAll('script').forEach((node) => node.remove())
        const state = useGlobalState()
        state.jwt.value = ''
        state.userJwt.value = ''
        state.showAddressCredential.value = false
        state.settings.value = { fetched: false, send_balance: 0, address: '', auto_reply: {} }
        state.openSettings.value = {
            ...state.openSettings.value,
            fetched: true,
            domains: [{ label: 'example.com', value: 'example.com' }],
            prefix: '',
        }
        request.mockClear()
        vi.spyOn(api, 'getSettings').mockResolvedValue('')
        vi.spyOn(api, 'getOpenSettings').mockResolvedValue(undefined)
        vi.spyOn(api, 'getUserSettings').mockResolvedValue(undefined)
        window.history.replaceState(null, '', '/')
        await router.replace('/')
        await router.isReady()
    })

    afterEach(() => {
        vi.restoreAllMocks()
    })

    it('drops the mailbox credential from the address bar when the auto-login link is opened', async () => {
        const historyLength = window.history.length
        await router.replace({ path: '/', query: { jwt: CREDENTIAL } })
        await router.isReady()
        await flushPromises()

        assertCredentialNotInBrowserUrl()
        // A second history entry would keep the credential reachable with the back button.
        expect(window.history.length).toBe(historyLength)
    })

    it.each(['/en/', '/user', '/admin'])('drops the mailbox credential from %s', async (path) => {
        await router.replace({ path, query: { jwt: CREDENTIAL } })
        await router.isReady()
        await flushPromises()
        assertCredentialNotInBrowserUrl()
    })

    it('does not install analytics or ads while the document URL still contains the mailbox credential', async () => {
        const { sightings, observer } = installScriptObserver()
        const note = (node) => {
            if (!node) return
            if (node.nodeType === 11) {
                Array.from(node.childNodes || []).forEach(note)
                return
            }
            const src = node.getAttribute?.('src') || node.src || ''
            if (THIRD_PARTY_SCRIPT.test(String(src))) {
                sightings.push({ src: String(src), href: browserUrl() })
            }
        }
        const originalAppend = Node.prototype.appendChild
        const originalSetAttribute = Element.prototype.setAttribute
        Node.prototype.appendChild = function (node) {
            note(node)
            return originalAppend.call(this, node)
        }
        Element.prototype.setAttribute = function (name, value) {
            const result = originalSetAttribute.call(this, name, value)
            if (String(name).toLowerCase() === 'src') note(this)
            return result
        }
        window.history.replaceState(null, '', `/?jwt=${CREDENTIAL}`)
        await router.replace({ path: '/', query: { jwt: CREDENTIAL } })

        const app = createApp(App)
        app.use(i18n)
        app.use(router)
        app.use(createHead())
        try {
            app.mount('#app')
            await router.isReady()
            await flushPromises()
            await nextTick()
            await vi.waitFor(() => {
                const sources = sightings.map((entry) => entry.src).join('\n')
                if (!sources.includes('cloudflareinsights.com') || !sources.includes('googlesyndication.com')) {
                    throw new Error('third-party scripts were not inserted')
                }
            })
            const leaked = sightings.filter((entry) => entry.href.includes(CREDENTIAL) || /[?&]jwt=/.test(entry.href))
            expect(leaked).toEqual([])
            assertCredentialNotInBrowserUrl()
        } finally {
            Node.prototype.appendChild = originalAppend
            Element.prototype.setAttribute = originalSetAttribute
            observer.disconnect()
            app.unmount()
        }
    })

    it('does not put the mailbox bearer credential in the mailbox auto-login link', async () => {
        const { jwt, showAddressCredential } = useGlobalState()
        jwt.value = CREDENTIAL
        showAddressCredential.value = true

        const app = createApp({
            render: () => h(NMessageProvider, null, { default: () => h(AddressBar) }),
        })
        app.use(i18n)
        app.use(router)
        app.use(createHead())
        const root = document.createElement('div')
        document.body.appendChild(root)
        app.mount(root)
        await flushPromises()
        await nextTick()

        const setupState = findSetupState(app._instance.subTree, 'AddressBar')
        const link = setupState.getUrlWithJwt()
        expect(link).not.toContain(CREDENTIAL)
        expect(link).not.toMatch(/[?&]jwt=/)
        const rendered = document.body.innerHTML
        expect(rendered).not.toContain(`jwt=${CREDENTIAL}`)
        const urls = rendered.match(/https?:\/\/[^"'<\s]+/g) || []
        expect(urls.filter((url) => url.includes(CREDENTIAL))).toEqual([])

        app.unmount()
    })

    it('does not put the mailbox bearer credential in the admin create-account auto-login link', async () => {
        const app = createApp({
            render: () => h(NMessageProvider, null, { default: () => h(CreateAccount) }),
        })
        app.use(i18n)
        app.use(router)
        app.use(createHead())
        const root = document.createElement('div')
        document.body.appendChild(root)
        app.mount(root)
        await flushPromises()

        const setupState = findSetupState(app._instance.subTree, 'CreateAccount')
        setupState.emailName = 'user'
        setupState.emailDomain = 'example.com'
        vi.spyOn(api, 'fetch').mockResolvedValue({
            jwt: CREDENTIAL,
            address: 'user@example.com',
            password: '',
        })
        await setupState.newEmail()
        await flushPromises()
        await nextTick()

        const link = setupState.getUrlWithJwt()
        expect(link).not.toContain(CREDENTIAL)
        expect(link).not.toMatch(/[?&]jwt=/)
        const rendered = document.body.innerHTML
        expect(rendered).not.toContain(`jwt=${CREDENTIAL}`)
        const urls = rendered.match(/https?:\/\/[^"'<\s]+/g) || []
        expect(urls.filter((url) => url.includes(CREDENTIAL))).toEqual([])

        app.unmount()
    })

    it('sends the stored mailbox credential only on the Authorization header', async () => {
        useGlobalState().jwt.value = CREDENTIAL
        await api.fetch('/api/mails?limit=10&offset=0')
        expect(request).toHaveBeenCalled()
        const [url, config] = request.mock.calls.at(-1)
        expect(String(url)).not.toContain(CREDENTIAL)
        expect(String(url)).not.toMatch(/[?&]jwt=/)
        expect(config.headers.Authorization).toBe(`Bearer ${CREDENTIAL}`)
        const serialized = JSON.stringify(config)
        expect(serialized.match(new RegExp(CREDENTIAL, 'g'))).toEqual([CREDENTIAL])
    })
})
