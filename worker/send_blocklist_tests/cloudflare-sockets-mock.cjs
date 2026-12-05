// Test stand-in for cloudflare:sockets, shaped from worker-mailer 1.1.5.
// WorkerMailer.connect() reads a 220 greeting, writes EHLO, then MAIL FROM,
// RCPT TO, DATA, the message, and QUIT. Each read waits until the previous
// write has been answered. The address text is copied into RCPT TO unchanged.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function pushText(state, text) {
    const value = encoder.encode(text);
    if (state.waiters.length > 0) {
        state.waiters.shift()({ value, done: false });
        return;
    }
    state.pending.push(value);
}

function replyFor(record, text) {
    const line = text.split("\r\n")[0] ?? "";
    if (/^EHLO |^HELO /i.test(line)) {
        return "250-mock.smtp\r\n250 OK\r\n";
    }
    if (/^MAIL FROM:/i.test(line)) {
        return "250 OK\r\n";
    }
    if (/^RCPT TO:/i.test(line)) {
        const match = line.match(/<([^>]+)>/);
        record.rcpt.push(match ? match[1] : line);
        return "250 OK\r\n";
    }
    if (/^DATA$/i.test(line)) {
        return "354 End data with <CR><LF>.<CR><LF>\r\n";
    }
    if (/^QUIT$/i.test(line)) {
        return "221 Bye\r\n";
    }
    if (/^RSET$/i.test(line)) {
        return "250 OK\r\n";
    }
    return "250 OK\r\n";
}

function connect() {
    const record = { rcpt: [], writes: [] };
    const sessions = globalThis.__smtpSessions ?? [];
    sessions.push(record);
    globalThis.__smtpSessions = sessions;

    const state = { pending: [], waiters: [] };
    pushText(state, "220 mock.smtp ready\r\n");

    const reader = {
        read() {
            if (state.pending.length > 0) {
                return Promise.resolve({ value: state.pending.shift(), done: false });
            }
            return new Promise((resolve) => {
                state.waiters.push(resolve);
            });
        },
        releaseLock() { },
    };

    const writer = {
        write(chunk) {
            const text = decoder.decode(chunk);
            record.writes.push(text);
            pushText(state, replyFor(record, text));
            return Promise.resolve();
        },
        releaseLock() { },
    };

    return {
        readable: { getReader: () => reader },
        writable: { getWriter: () => writer },
        opened: Promise.resolve(),
        close: () => Promise.resolve(),
        startTls() {
            throw new Error("STARTTLS was not expected");
        },
    };
}

module.exports = { connect };
