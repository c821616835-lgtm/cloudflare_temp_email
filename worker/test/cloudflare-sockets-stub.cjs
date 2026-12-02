// Stand-in so the worker module graph can load under Node.
// worker-mailer@1.1.5 requires this module at import time
// (dist/index.js, `require("cloudflare:sockets")`). The webhook tests do not
// open a socket; connect throws if something reaches it.
module.exports = {
    connect() {
        throw new Error("cloudflare:sockets connect is not used by these tests");
    },
};
