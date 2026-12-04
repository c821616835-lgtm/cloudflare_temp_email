import { createMimeMessage } from "mimetext";
import { getBooleanValue } from "../utils";
import { isEnvelopeSenderAuthenticated } from "./sender_auth";

export const auto_reply = async (
    message: ForwardableEmailMessage, env: Bindings, rawEmail?: string
): Promise<void> => {
    const message_id = message.headers.get("Message-ID");
    // auto reply email
    if (getBooleanValue(env.ENABLE_AUTO_REPLY) && message_id) {
        try {
            const results = await env.DB.prepare(
                `SELECT * FROM auto_reply_mails where address = ? and enabled = 1`
            ).bind(message.to).first<Record<string, string>>();
            const sender = message.from.trim().toLowerCase();
            const allowedSender = results?.source_prefix?.trim().toLowerCase();
            if (!results || !allowedSender || sender !== allowedSender) {
                return;
            }
            const raw = rawEmail ?? await new Response(message.raw).text();
            if (!isEnvelopeSenderAuthenticated(raw, sender)) {
                console.log(`Skip auto reply to unauthenticated sender ${message.from}`);
                return;
            }
            const msg = createMimeMessage();
            msg.setHeader("In-Reply-To", message_id);
            msg.setSender({
                name: results.name || results.address,
                addr: results.address
            });
            msg.setRecipient(message.from);
            msg.setSubject(results.subject || "Auto-reply");
            msg.addMessage({
                contentType: 'text/plain',
                data: results.message || "This is an auto-reply message, please reconact later."
            });
            const { EmailMessage } = await import('cloudflare:email');
            const replyMessage = new EmailMessage(
                message.to,
                message.from,
                msg.asRaw()
            );
            // @ts-ignore
            await message.reply(replyMessage);
        } catch (error) {
            console.log("reply email error", error);
        }
    }
}
