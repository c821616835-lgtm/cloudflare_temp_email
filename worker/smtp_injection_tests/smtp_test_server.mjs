// Line-oriented SMTP listener. It accepts a command when the line matches
// the command the worker-mailer 1.1.5 client writes (MAIL FROM / RCPT TO /
// DATA) and, once DATA has started, treats a line containing only "." as the
// end of the message. A second transaction after that dot is queued too.

import net from "node:net";

export async function startSmtpServer() {
    /** @type {{ lines: string[], acceptedEver: string[], queued: { from: string | null, rcpts: string[], data: string }[] }[]} */
    const connections = [];

    const sockets = new Set();
    const server = net.createServer((socket) => {
        const conn = { lines: [], acceptedEver: [], queued: [] };
        connections.push(conn);
        sockets.add(socket);
        socket.on("close", () => sockets.delete(socket));
        socket.setNoDelay(true);
        socket.write("220 localhost ESMTP test\r\n");
        let buffer = "";
        let inData = false;
        /** @type {string[]} */
        let dataLines = [];
        /** @type {{ from: string | null, rcpts: string[] }} */
        let tx = { from: null, rcpts: [] };

        const reply = (line) => {
            if (!socket.destroyed) {
                socket.write(line);
            }
        };

        const handleCommand = (line) => {
            conn.lines.push(line);
            const upper = line.toUpperCase();
            if (upper.startsWith("EHLO") || upper.startsWith("HELO")) {
                reply("250-localhost\r\n250 OK\r\n");
                return;
            }
            if (/^MAIL FROM:\s*<[^<>\s]+>\s*$/i.test(line)) {
                tx = { from: line.slice("MAIL FROM:".length).trim(), rcpts: [] };
                reply("250 OK\r\n");
                return;
            }
            if (upper.startsWith("MAIL FROM:")) {
                reply("501 bad sender\r\n");
                return;
            }
            // Angle-addr with nothing after it. A trailing extra ">" is rejected.
            if (/^RCPT TO:\s*<[^<>\s]+>\s*$/i.test(line)) {
                const recipient = line.slice(line.indexOf("<")).trim();
                tx.rcpts.push(recipient);
                conn.acceptedEver.push(recipient);
                reply("250 OK\r\n");
                return;
            }
            if (upper.startsWith("RCPT TO:")) {
                reply("501 bad recipient\r\n");
                return;
            }
            if (upper === "DATA") {
                inData = true;
                dataLines = [];
                reply("354 End data with <CR><LF>.<CR><LF>\r\n");
                return;
            }
            if (upper === "RSET") {
                tx = { from: null, rcpts: [] };
                reply("250 OK\r\n");
                return;
            }
            if (upper === "QUIT") {
                reply("221 Bye\r\n");
                socket.end();
                return;
            }
            reply("500 unrecognized\r\n");
        };

        socket.on("data", (chunk) => {
            buffer += chunk.toString("utf8");
            while (true) {
                const newlineAt = buffer.indexOf("\n");
                if (newlineAt < 0) {
                    break;
                }
                let line = buffer.slice(0, newlineAt);
                buffer = buffer.slice(newlineAt + 1);
                if (line.endsWith("\r")) {
                    line = line.slice(0, -1);
                }
                if (inData) {
                    conn.lines.push(line);
                    if (line === ".") {
                        inData = false;
                        conn.queued.push({
                            from: tx.from,
                            rcpts: [...tx.rcpts],
                            data: dataLines.join("\n"),
                        });
                        dataLines = [];
                        tx = { from: null, rcpts: [] };
                        reply("250 Queued\r\n");
                    } else {
                        dataLines.push(line);
                    }
                    continue;
                }
                handleCommand(line);
            }
        });
    });

    await new Promise((resolve) => {
        server.listen(0, "127.0.0.1", () => resolve(undefined));
    });
    const address = server.address();
    if (!address || typeof address === "string") {
        throw new Error("SMTP test server has no port");
    }

    return {
        port: address.port,
        connections,
        close() {
            for (const socket of sockets) {
                socket.destroy();
            }
            return new Promise((resolve, reject) => {
                server.close((error) => {
                    if (error) {
                        reject(error);
                    } else {
                        resolve(undefined);
                    }
                });
            });
        },
    };
}
