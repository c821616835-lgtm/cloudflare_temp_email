// worker-mailer loads this module while the worker graph is imported.
// Attachment presign tests never open a socket. The real module is the
// Cloudflare Workers runtime built-in, which is not shipped in this repo.
class Socket {}

module.exports = {
    Socket,
    connect() {
        throw new Error("cloudflare:sockets is not part of the attachment upload path");
    },
};
