// Received-message fixture. The HTML is what an outside sender can put in a
// text/html body. Storage reads use obvious placeholders, never real secrets.

function steal(vector) {
    return [
        `top.__ran=Object.assign(top.__ran||{},{${vector}:true})`,
        'top.__exfil={jwt:localStorage.getItem(\'jwt\'),userJwt:localStorage.getItem(\'userJwt\'),adminAuth:localStorage.getItem(\'adminAuth\'),auth:localStorage.getItem(\'auth\')}',
    ].join(';');
}

export const ATTACK_HTML = [
    '<p id="mail-marker">hello-mail</p>',
    `<img src="data:text/plain,not-an-image" alt="" onerror="${steal('img')}">`,
    `<svg xmlns="http://www.w3.org/2000/svg" onload="${steal('svg')}"></svg>`,
    `<details open ontoggle="${steal('details')}"><summary>x</summary></details>`,
    `<iframe srcdoc="&lt;script&gt;${steal('frame')}&lt;/script&gt;"></iframe>`,
    `<script>${steal('script')}</script>`,
    `<a id="js-link" href="javascript:void(top.__linkRan=true)" style="display:inline-block;width:80px;height:24px">click-me</a>`,
].join('');

export function buildRawEmail(html = ATTACK_HTML) {
    const boundary = '----=_stored_xss_boundary';
    return [
        'From: Attacker <attacker@example.test>',
        'To: victim@example.test',
        'Subject: Hello',
        'MIME-Version: 1.0',
        `Content-Type: multipart/alternative; boundary="${boundary}"`,
        '',
        `--${boundary}`,
        'Content-Type: text/plain; charset="utf-8"',
        'Content-Transfer-Encoding: 8bit',
        '',
        'hello-mail',
        `--${boundary}`,
        'Content-Type: text/html; charset="utf-8"',
        'Content-Transfer-Encoding: 8bit',
        '',
        html,
        `--${boundary}--`,
        '',
    ].join('\r\n');
}

export function buildStoredRecord() {
    return {
        id: '1',
        raw: buildRawEmail(),
        source: 'attacker@example.test',
        address: 'victim@example.test',
        created_at: '2026-01-01 00:00:00',
    };
}
