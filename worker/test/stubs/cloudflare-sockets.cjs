// Stand-in for the Workers runtime module. This test never opens a socket.
module.exports.connect = function connect() {
    throw new Error("cloudflare:sockets is not used by the address-deletion test");
};
