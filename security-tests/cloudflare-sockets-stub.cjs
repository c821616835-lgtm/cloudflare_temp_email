// worker-mailer@1.1.5 loads this module at import time and calls connect only
// when an SMTP session is constructed. The Resend path under test never
// constructs WorkerMailer. connect throws so an SMTP send cannot pass here.
module.exports = {
  connect() {
    throw new Error('cloudflare:sockets connect is not available in this test runtime')
  },
}
