class EmailMessage {
    constructor(from, to, raw) {
        this.from = from;
        this.to = to;
        this.raw = raw;
    }
}

function connect() {
    throw new Error('cloudflare:sockets is not used by these tests');
}

module.exports = { connect, EmailMessage };
