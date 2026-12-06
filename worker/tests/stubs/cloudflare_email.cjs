// Load-time stand-in for the Workers email binding. The access-password
// checks under test return before mail is handed to EmailMessage.
module.exports = {
    EmailMessage: class EmailMessage {
        constructor() {
            throw new Error('cloudflare:email is not available in this test');
        }
    },
};
