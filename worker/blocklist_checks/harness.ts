import worker from "../src/worker";

// Test-only entry. The product email handler is the exported email() function.
// This constructs the message fields that handler reads and calls it inside the
// same worker isolate, with the same bindings, as a fetch request.
class DeliveredMessage {
    from: string;
    to: string;
    raw: ReadableStream;
    rawSize: number;
    headers: Headers;
    rejected: string | null;

    constructor(from: string, to: string, rawText: string, messageId: string) {
        this.from = from;
        this.to = to;
        this.raw = new Blob([rawText]).stream();
        this.rawSize = new TextEncoder().encode(rawText).byteLength;
        this.headers = new Headers({ "Message-ID": messageId });
        this.rejected = null;
    }

    setReject(reason: string) {
        this.rejected = reason;
    }

    async forward(_address: string) {
        throw new Error("email forward was not configured");
    }
}

export default {
    async fetch(request: Request, env: Bindings, ctx: ExecutionContext): Promise<Response> {
        const url = new URL(request.url);
        if (url.pathname === "/__test/deliver" && request.method === "POST") {
            const body = await request.json<{
                from: string;
                to: string;
                raw: string;
                messageId: string;
            }>();
            const message = new DeliveredMessage(body.from, body.to, body.raw, body.messageId);
            await worker.email(message as unknown as ForwardableEmailMessage, env, ctx);
            return Response.json({ rejected: message.rejected });
        }
        return worker.fetch(request, env, ctx);
    },
};
