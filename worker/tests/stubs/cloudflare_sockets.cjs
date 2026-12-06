// Load-time stand-in for the Workers runtime module that worker-mailer
// requires while the worker module is evaluated. Mailbox password checks
// finish before any socket is opened. connect() throws so a test cannot
// treat a stubbed connection as a successful send.
module.exports = {
    connect() {
        throw new Error('cloudflare:sockets is not available in this test');
    },
};
