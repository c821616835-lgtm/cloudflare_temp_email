import { getBooleanValue, getStringArray } from "../utils";
import { commonParseMail } from "../common";

// Cloudflare Email Routing prepends its own Authentication-Results field, so
// it is the topmost one. Any other Authentication-Results or Received-SPF
// field may have been written by the sender and must not be trusted.
const TRUSTED_AUTHSERV_ID = "mx.cloudflare.net";
const CHECKED_METHODS = ["spf", "dkim", "dmarc"];

// Splits an Authentication-Results value on top-level ";", dropping comments
// and blanking quoted strings. Returns null when comments or quotes are
// unbalanced.
const splitAuthResults = (value: string): string[] | null => {
    const parts: string[] = [];
    let current = "";
    let depth = 0;
    let inQuote = false;
    for (let i = 0; i < value.length; i++) {
        const ch = value[i];
        if (ch === "\\" && (inQuote || depth > 0)) {
            i++;
            continue;
        }
        if (inQuote) {
            if (ch === "\"") {
                inQuote = false;
                current += "\"\"";
            }
            continue;
        }
        if (ch === "(") {
            depth++;
            current += " ";
            continue;
        }
        if (depth > 0) {
            if (ch === ")") depth--;
            continue;
        }
        if (ch === ")") return null;
        if (ch === "\"") {
            inQuote = true;
            continue;
        }
        if (ch === ";") {
            parts.push(current.trim());
            current = "";
            continue;
        }
        current += ch;
    }
    if (depth > 0 || inQuote) return null;
    parts.push(current.trim());
    return parts;
}

// Returns every result per method, or null when the field was not added by
// the trusted receiving platform. A malformed trusted field fails every method.
const parseTrustedAuthResults = (value: string): Map<string, string[]> | null => {
    const authservId = value.trim().split(/[\s;(]/)[0]?.toLowerCase();
    if (authservId !== TRUSTED_AUTHSERV_ID) return null;

    const parts = splitAuthResults(value);
    if (!parts) {
        return new Map(CHECKED_METHODS.map((method) => [method, ["permerror"]]));
    }

    const results = new Map<string, string[]>();
    for (const resinfo of parts.slice(1)) {
        const match = /^([a-z0-9_-]+)(?:\/[0-9]+)?\s*=\s*([a-z0-9_-]+)/i.exec(resinfo);
        if (!match) continue;
        const method = match[1].toLowerCase();
        const result = match[2].toLowerCase();
        results.set(method, [...(results.get(method) ?? []), result]);
    }
    return results;
}

export const check_if_junk_mail = async (
    env: Bindings, address: string,
    parsedEmailContext: ParsedEmailContext,
    message_id: string | null
): Promise<boolean> => {
    if (!getBooleanValue(env.ENABLE_CHECK_JUNK_MAIL)) {
        return false;
    }
    const parsedEmail = await commonParseMail(parsedEmailContext);
    if (!parsedEmail?.headers) return false;

    const checkListWhenExist = getStringArray(env.JUNK_MAIL_CHECK_LIST);
    const forcePassList = getStringArray(env.JUNK_MAIL_FORCE_PASS_LIST);
    const passedList: string[] = [];
    const existList: string[] = [];

    const topAuthResults = parsedEmail.headers.find(
        (header) => header["key"]?.toLowerCase() == "authentication-results"
    );
    const trustedResults = topAuthResults?.["value"]
        ? parseTrustedAuthResults(topAuthResults["value"])
        : null;

    for (const method of CHECKED_METHODS) {
        const methodResults = trustedResults?.get(method);
        if (!methodResults?.length) continue;
        existList.push(method);
        if (methodResults.every((result) => result === "pass")) {
            passedList.push(method);
        }
    }

    // check if all checkListWhenExist item passed when exist
    if (checkListWhenExist?.some(
        (checkName) => existList.includes(checkName.toLowerCase())
            && !passedList.includes(checkName.toLowerCase())
    )) {
        return true;
    }

    if (forcePassList?.length == 0) return false;

    // check force pass list
    return forcePassList.some(
        (checkName) => !passedList.includes(checkName.toLowerCase())
    );
}
