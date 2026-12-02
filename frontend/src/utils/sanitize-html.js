import createDOMPurify from 'dompurify';

// Never add allow-scripts: combined with allow-same-origin it lets mail script the app.
export const IFRAME_SANDBOX = 'allow-same-origin allow-popups allow-popups-to-escape-sandbox';

const purify = createDOMPurify(window);

// Inline images (cid:) are rewritten to blob: URLs created by email-parser.js;
// keep only same-origin blob: sources on <img>, which cannot run code.
purify.addHook('uponSanitizeAttribute', (node, data) => {
    if (
        data.attrName === 'src'
        && node.nodeName === 'IMG'
        && typeof data.attrValue === 'string'
        && data.attrValue.startsWith(`blob:${window.location.origin}/`)
    ) {
        data.forceKeepAttr = true;
    }
});

/**
 * Sanitize untrusted mail HTML (received or sent) before inserting it into the page.
 * Scripts, event handlers and javascript: URLs are removed.
 * @param {string} html
 * @returns {string}
 */
export function sanitizeMailHtml(html) {
    if (!html) return '';
    return purify.sanitize(String(html), {
        WHOLE_DOCUMENT: true,
        ADD_ATTR: ['target'],
    });
}
