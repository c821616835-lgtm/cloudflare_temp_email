import { createApp } from 'vue';
import { createMemoryHistory, createRouter } from 'vue-router';
import i18n from '../../src/i18n.ts';
import { processItem } from '../../src/utils/email-parser.js';
import MailContentRenderer from '../../src/components/MailContentRenderer.vue';
import ShadowHtmlComponent from '../../src/components/ShadowHtmlComponent.vue';
import Mail from '../../src/views/telegram/Mail.vue';
import { buildStoredRecord } from './fixture.js';

const params = new URLSearchParams(location.search);
const caseName = params.get('case') || 'mailbox';

window.__exfil = null;
window.__linkRan = false;
window.__harnessReady = false;
window.__harnessError = null;

function walkRoots(root, visit) {
    visit(root);
    if (!root.querySelectorAll) return;
    for (const el of root.querySelectorAll('*')) {
        if (el.shadowRoot) walkRoots(el.shadowRoot, visit);
    }
}

function markerVisible() {
    const chunks = [];
    if (document.body) chunks.push(document.body.innerText || '', document.body.textContent || '');
    walkRoots(document.body || document, (root) => {
        chunks.push(root.textContent || '');
        if (!root.querySelectorAll) return;
        for (const iframe of root.querySelectorAll('iframe')) {
            chunks.push(iframe.srcdoc || '');
            try {
                if (iframe.contentDocument && iframe.contentDocument.body) {
                    chunks.push(iframe.contentDocument.body.textContent || '');
                }
            } catch {
                // A sandboxed frame that cannot be read is still a rendered frame.
            }
        }
    });
    return chunks.join('\n').includes('hello-mail');
}

function linkBox() {
    let box = null;
    const consider = (anchor, offsetX, offsetY) => {
        const href = (anchor.getAttribute('href') || '').toLowerCase();
        if (!href.startsWith('javascript:')) return;
        const rect = anchor.getBoundingClientRect();
        if (rect.width < 1 || rect.height < 1) return;
        box = {
            x: offsetX + rect.x + rect.width / 2,
            y: offsetY + rect.y + rect.height / 2,
        };
    };
    walkRoots(document, (root) => {
        if (!root.querySelectorAll) return;
        for (const anchor of root.querySelectorAll('a')) consider(anchor, 0, 0);
        for (const iframe of root.querySelectorAll('iframe')) {
            let doc = null;
            try {
                doc = iframe.contentDocument;
            } catch {
                doc = null;
            }
            if (!doc) continue;
            const frameRect = iframe.getBoundingClientRect();
            for (const anchor of doc.querySelectorAll('a')) {
                consider(anchor, frameRect.x, frameRect.y);
            }
        }
    });
    return box;
}

function reachableDanger() {
    const hits = [];
    const seen = new Set();
    const note = (label) => {
        if (!seen.has(label)) {
            seen.add(label);
            hits.push(label);
        }
    };
    const scan = (root) => {
        if (!root.querySelectorAll) return;
        for (const el of root.querySelectorAll('*')) {
            const tag = (el.tagName || '').toLowerCase();
            if (tag === 'script') {
                const parent = el.parentElement;
                const harnessScript = !!el.src
                    || parent === document.head
                    || parent === document.body;
                if (!harnessScript) note('script');
            }
            for (const attr of [...(el.attributes || [])]) {
                const name = attr.name.toLowerCase();
                const value = (attr.value || '').replace(/\s+/g, '').toLowerCase();
                if (name.startsWith('on')) note(name);
                if ((name === 'href' || name === 'src' || name === 'xlink:href')
                    && value.startsWith('javascript:')) {
                    note('javascript-url');
                }
            }
            if (el.shadowRoot) scan(el.shadowRoot);
            if (tag === 'iframe') {
                const sandbox = el.getAttribute('sandbox');
                const tokens = (sandbox || '').split(/\s+/).filter(Boolean);
                const isolated = sandbox !== null && !tokens.includes('allow-same-origin');
                if (!isolated) {
                    try {
                        if (el.contentDocument) scan(el.contentDocument);
                    } catch {
                        // Cross-origin frames are not the site origin.
                    }
                }
            }
        }
    };
    scan(document);
    return hits;
}

function iframeSandboxes() {
    const values = [];
    walkRoots(document, (root) => {
        if (!root.querySelectorAll) return;
        for (const iframe of root.querySelectorAll('iframe')) {
            values.push(iframe.getAttribute('sandbox'));
        }
    });
    return values;
}

async function mount() {
    const record = buildStoredRecord();
    let wasmHtml = null;
    let wasmError = null;
    try {
        const { parse_message } = await import('mail-parser-wasm');
        wasmHtml = parse_message(record.raw).body_html || '';
    } catch (error) {
        wasmError = String(error && error.message ? error.message : error);
    }
    const parsed = await processItem({ ...record });

    if (caseName === 'fallback') {
        delete Element.prototype.attachShadow;
    }

    if (caseName === 'telegram') {
        const router = createRouter({
            history: createMemoryHistory(),
            routes: [{ path: '/', component: Mail }],
        });
        const app = createApp(Mail);
        app.use(router);
        app.use(i18n);
        await router.push({ path: '/', query: { mail_id: '1' } });
        await router.isReady();
        app.mount('#app');
    } else if (caseName === 'fallback') {
        const app = createApp(ShadowHtmlComponent, { htmlContent: parsed.message });
        app.mount('#app');
    } else {
        const app = createApp(MailContentRenderer, {
            mail: parsed,
            showEMailTo: false,
            showReply: false,
        });
        app.use(i18n);
        app.mount('#app');
    }

    window.__openFullscreen = () => {
        const button = [...document.querySelectorAll('button')]
            .find((item) => /全屏|Fullscreen/.test(item.textContent || ''));
        if (button) button.click();
        return !!button;
    };

    // Event handlers and srcdoc scripts run on the next tasks after insertion.
    await new Promise((resolve) => setTimeout(resolve, 800));

    window.__mailProbe = {
        caseName,
        marker: markerVisible(),
        exfil: window.__exfil,
        linkRan: window.__linkRan,
        linkBox: linkBox(),
        iframeSandboxes: iframeSandboxes(),
        wasmError,
        wasmHasHandler: typeof wasmHtml === 'string' && /onerror|onload|ontoggle|<script/i.test(wasmHtml),
        messageHasHandler: typeof parsed.message === 'string' && /onerror|onload|ontoggle|<script/i.test(parsed.message),
        messageHasMarker: typeof parsed.message === 'string' && parsed.message.includes('hello-mail'),
        ran: window.__ran || null,
        danger: reachableDanger(),
    };
    window.__harnessReady = true;
}

mount().catch((error) => {
    window.__harnessError = String(error && error.stack ? error.stack : error);
    window.__harnessReady = true;
});
