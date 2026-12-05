// Test stand-in for cloudflare:email. sendMailToVerifyAddress passes the
// recipient as the second EmailMessage argument, then calls SEND_MAIL.send.

class EmailMessage {
    constructor(from, to, raw) {
        this.from = from;
        this.to = to;
        this.raw = raw;
        const messages = globalThis.__cfEmailMessages ?? [];
        messages.push(this);
        globalThis.__cfEmailMessages = messages;
    }
}

module.exports = { EmailMessage };
