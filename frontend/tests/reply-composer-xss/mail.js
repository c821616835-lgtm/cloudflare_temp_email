// Image error handler, the same shape as an untrusted text/plain part.
// It records whether it ran and whether it could read the mailbox
// credential and admin password keys from browser storage.
export const LIVE_MARKUP = '<img src="x" alt="xss-probe" onerror="window.__xssFired=true;window.__stolenJwt=localStorage.getItem(\'jwt\');window.__stolenAdmin=localStorage.getItem(\'adminAuth\')">';

export function buildAlternativeRaw({ text, html, subject }) {
    const boundary = '----xss-boundary';
    return [
        'From: Attacker <attacker@example.test>',
        'To: victim@example.test',
        `Subject: ${subject}`,
        'MIME-Version: 1.0',
        `Content-Type: multipart/alternative; boundary="${boundary}"`,
        '',
        `--${boundary}`,
        'Content-Type: text/plain; charset=utf-8',
        'Content-Transfer-Encoding: 8bit',
        '',
        text,
        `--${boundary}`,
        'Content-Type: text/html; charset=utf-8',
        'Content-Transfer-Encoding: 8bit',
        '',
        html,
        `--${boundary}--`,
        '',
    ].join('\r\n');
}

export function rawForCase(mailCase) {
    if (mailCase === 'forward') {
        return buildAlternativeRaw({
            subject: 'forward me',
            text: 'plain text only',
            html: `<p>forward-marker</p>${LIVE_MARKUP}`,
        });
    }
    return buildAlternativeRaw({
        subject: 'quote me',
        text: `hello quoted-marker ${LIVE_MARKUP}`,
        html: '<p>harmless html body</p>',
    });
}
