import { createApp, h } from 'vue'
import { NMessageProvider } from 'naive-ui'
import i18n from '../src/i18n.ts'
import { processItem } from '../src/utils/email-parser.js'
import ShadowHtmlComponent from '../src/components/ShadowHtmlComponent.vue'
import MailContentRenderer from '../src/components/MailContentRenderer.vue'
import MailBox from '../src/components/MailBox.vue'
import SendBox from '../src/components/SendBox.vue'

function rowFrom(raw) {
    return {
        id: 7,
        source: 'attacker@example.test',
        address: 'victim@example.test',
        created_at: '2020-01-01 00:00:00',
        raw,
    }
}

export async function mount({ raw, component, disableShadow = false, htmlContent = '' }) {
    window.__exfil = null
    if (disableShadow) {
        Element.prototype.attachShadow = undefined
    }
    const row = rowFrom(raw)
    const mail = await processItem(row)
    window.__parsed = {
        subject: mail.subject,
        message: mail.message,
        text: mail.text,
    }
    const host = document.createElement('div')
    host.id = 'xss-mount'
    document.body.appendChild(host)

    let app
    if (component === 'shadow') {
        app = createApp(ShadowHtmlComponent, { htmlContent: mail.message || '' })
    } else if (component === 'renderer') {
        app = createApp(MailContentRenderer, { mail })
        app.use(i18n)
    } else if (component === 'mailbox') {
        app = createApp({
            render() {
                return h(NMessageProvider, null, {
                    default: () => h(MailBox, {
                        fetchMailData: async () => ({ results: [row], count: 1 }),
                        deleteMail: async () => {},
                    }),
                })
            },
        })
        app.use(i18n)
    } else if (component === 'sendbox') {
        const sent = {
            id: 9,
            address: 'victim@example.test',
            created_at: '2020-01-01 00:00:00',
            raw: JSON.stringify({
                version: 'v2',
                from_name: 'Victim',
                to_mail: 'other@example.test',
                to_name: 'Other',
                subject: 'Sent',
                is_html: true,
                content: htmlContent || mail.message,
            }),
        }
        app = createApp({
            render() {
                return h(NMessageProvider, null, {
                    default: () => h(SendBox, {
                        fetchMailData: async () => ({ results: [sent], count: 1 }),
                        deleteMail: async () => {},
                    }),
                })
            },
        })
        app.use(i18n)
    } else {
        throw new Error(`unknown component ${component}`)
    }
    app.mount(host)
}
