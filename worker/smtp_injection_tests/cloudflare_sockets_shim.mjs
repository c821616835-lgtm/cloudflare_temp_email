// Stand-in for the cloudflare:sockets module that worker-mailer 1.1.5 imports.
// The product's WorkerMailer.send path calls connect(), then uses
// socket.opened, socket.readable.getReader(), socket.writable.getWriter(),
// and socket.close() (see worker-mailer@1.1.5 dist/index.mjs). Bytes written
// by that client are delivered to a real TCP socket unchanged.

import net from "node:net";

/**
 * @param {{ hostname: string, port: number } | string} address
 * @param {{ secureTransport?: string, allowHalfOpen?: boolean }} [_options]
 */
export function connect(address, _options = {}) {
    const hostname = typeof address === "string" ? address : address.hostname;
    const port = typeof address === "string" ? 25 : address.port;
    const socket = net.connect({ host: hostname, port });
    socket.setNoDelay(true);

    let settled = false;
    let openedResolve;
    let openedReject;
    const opened = new Promise((resolve, reject) => {
        openedResolve = resolve;
        openedReject = reject;
    });
    const failOpen = (error) => {
        if (settled) {
            return;
        }
        settled = true;
        openedReject(error);
    };
    socket.once("connect", () => {
        if (settled) {
            return;
        }
        settled = true;
        openedResolve(undefined);
    });
    socket.once("error", failOpen);

    let readableClosed = false;
    const readable = new ReadableStream({
        start(controller) {
            socket.on("data", (chunk) => {
                if (readableClosed) {
                    return;
                }
                const bytes = new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
                try {
                    controller.enqueue(bytes);
                } catch {
                    readableClosed = true;
                }
            });
            socket.on("end", () => {
                if (readableClosed) {
                    return;
                }
                readableClosed = true;
                try {
                    controller.close();
                } catch {
                    // reader already cancelled
                }
            });
            socket.on("error", (error) => {
                if (readableClosed) {
                    return;
                }
                readableClosed = true;
                try {
                    controller.error(error);
                } catch {
                    // reader already cancelled
                }
            });
        },
        cancel() {
            readableClosed = true;
            socket.destroy();
        },
    });

    const writable = new WritableStream({
        write(chunk) {
            const data = Buffer.from(chunk);
            return new Promise((resolve, reject) => {
                socket.write(data, (error) => {
                    if (error) {
                        reject(error);
                    } else {
                        resolve();
                    }
                });
            });
        },
        close() {
            return new Promise((resolve) => {
                socket.end(() => resolve());
            });
        },
        abort(reason) {
            socket.destroy(reason instanceof Error ? reason : undefined);
        },
    });

    return {
        readable,
        writable,
        opened,
        closed: new Promise((resolve) => {
            socket.on("close", () => resolve(undefined));
        }),
        async close() {
            socket.destroy();
        },
        startTls() {
            throw new Error("startTls is not used by these tests");
        },
    };
}
