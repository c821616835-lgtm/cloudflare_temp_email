// Stand-in for the Workers runtime module. Telegram unbind does not call it.
module.exports = {
    connect() {
        throw new Error("cloudflare:sockets is not used on the Telegram unbind path");
    },
};
