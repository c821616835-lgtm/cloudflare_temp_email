"use strict";

// Loaded in place of cloudflare:* modules so the worker can be imported in Node.
// The daily-cap tests send mail through Resend's HTTP client, not these sockets.

function connect() {
    throw new Error("cloudflare:sockets connect is not used by the daily cap tests");
}

class EmailMessage {
    constructor(from, to, raw) {
        this.from = from;
        this.to = to;
        this.raw = raw;
    }
}

module.exports = { connect, EmailMessage };
