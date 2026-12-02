import DOMPurify from 'dompurify';

const purifier = DOMPurify(window);

const MAIL_SANITIZE_CONFIG = {
    // Keep leading <style>/<head> content of full HTML documents.
    FORCE_BODY: true,
    FORBID_TAGS: ['form', 'input', 'button', 'textarea', 'select', 'option', 'base', 'meta', 'link'],
    FORBID_ATTR: ['formaction', 'action'],
};

const isLocalBlobUrl = (value) => typeof value === 'string'
    && value.startsWith(`blob:${window.location.origin}/`);

purifier.addHook('uponSanitizeAttribute', (node, data) => {
    // Inline (cid:) attachments are rewritten to blob: URLs of this origin;
    // only allow them where they are loaded as images, never as navigable links.
    if (data.attrName === 'src' && node.nodeName === 'IMG' && isLocalBlobUrl(data.attrValue)) {
        data.forceKeepAttr = true;
    }
});

purifier.addHook('afterSanitizeAttributes', (node) => {
    if (node.nodeName === 'A' && node.hasAttribute('href')) {
        node.setAttribute('target', '_blank');
        node.setAttribute('rel', 'noopener noreferrer');
    }
});

export function sanitizeMailHtml(html) {
    if (!html) return '';
    return purifier.sanitize(String(html), MAIL_SANITIZE_CONFIG);
}

export function escapeHtml(text) {
    return String(text ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

export function textToHtml(text) {
    if (!text) return '';
    return `<pre style="white-space: pre-wrap; word-wrap: break-word;">${escapeHtml(text)}</pre>`;
}

// Sandbox for iframes that display mail HTML: no scripts and an opaque origin,
// so the frame cannot reach this origin's storage or DOM.
export const MAIL_IFRAME_SANDBOX = 'allow-popups allow-popups-to-escape-sandbox';
