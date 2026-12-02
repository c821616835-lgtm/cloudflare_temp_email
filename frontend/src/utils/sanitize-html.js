import createDOMPurify from 'dompurify';

const purifier = createDOMPurify(window);

// Inline cid: images are rewritten to blob URLs of attachment content whose
// MIME type the sender controls, so blob: is only kept where it cannot be
// navigated to as a document.
const BLOB_SRC_TAGS = new Set(['img']);

purifier.addHook('uponSanitizeAttribute', (node, data) => {
    if (data.attrName !== 'src' || !BLOB_SRC_TAGS.has(node.nodeName.toLowerCase())) {
        return;
    }
    const value = (data.attrValue || '').trim();
    if (value.startsWith(`blob:${window.location.origin}/`)) {
        data.forceKeepAttr = true;
    }
});

purifier.addHook('afterSanitizeAttributes', (node) => {
    if (node.nodeName.toLowerCase() === 'a' && node.hasAttribute('href')) {
        node.setAttribute('target', '_blank');
        node.setAttribute('rel', 'noopener noreferrer');
    }
});

const CONFIG = {
    FORCE_BODY: true,
    FORBID_TAGS: ['form', 'input', 'button', 'textarea', 'select', 'option', 'base', 'meta', 'link'],
};

export function sanitizeMailHtml(html) {
    if (!html) return '';
    return purifier.sanitize(String(html), CONFIG);
}

export function escapeHtml(text) {
    return String(text ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

export function sanitizeMailHtmlToFragment(html) {
    if (!html) return document.createDocumentFragment();
    return purifier.sanitize(String(html), { ...CONFIG, RETURN_DOM_FRAGMENT: true });
}
