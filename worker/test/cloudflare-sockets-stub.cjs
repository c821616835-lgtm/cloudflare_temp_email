// worker-mailer 1.1.5 requires this module while the worker file is loaded.
// Password login and mailbox reads do not open a socket. Calling connect here
// means a test reached SMTP send, which these cases do not exercise.
module.exports = {
    connect() {
        throw new Error('cloudflare:sockets connect was called');
    },
};
