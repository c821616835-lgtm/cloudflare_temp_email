// worker-mailer loads this module while the worker bundle is imported.
// Inbound forwarding never opens a socket. connect() throws if something does.
module.exports = {
    connect() {
        throw new Error("cloudflare:sockets connect is outside the forward tests");
    },
};
