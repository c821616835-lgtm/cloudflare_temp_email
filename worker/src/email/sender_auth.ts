// Email Routing prepends its own Authentication-Results field, so only the
// first such field in the raw message can be trusted; anything below it may
// have been written by the sender.
const CLOUDFLARE_AUTHSERV_ID = "mx.cloudflare.net";

type HeaderField = { key: string, value: string };

type AuthResult = {
    method: string,
    result: string,
    props: Record<string, string>,
};

const parseHeaderFields = (rawEmail: string): HeaderField[] => {
    const headerEnd = rawEmail.search(/\r?\n\r?\n/);
    const headerBlock = headerEnd >= 0 ? rawEmail.slice(0, headerEnd) : rawEmail;
    const fields: HeaderField[] = [];
    for (const line of headerBlock.split(/\r?\n/)) {
        if (/^[ \t]/.test(line)) {
            if (fields.length > 0) {
                fields[fields.length - 1].value += " " + line.trim();
            }
            continue;
        }
        const index = line.indexOf(":");
        if (index <= 0) continue;
        fields.push({
            key: line.slice(0, index).trim().toLowerCase(),
            value: line.slice(index + 1).trim(),
        });
    }
    return fields;
}

const stripComments = (value: string): string | null => {
    let output = "";
    let depth = 0;
    let inQuote = false;
    for (let i = 0; i < value.length; i++) {
        const char = value[i];
        if (char === "\\" && (inQuote || depth > 0)) {
            if (depth === 0) output += char + (value[i + 1] ?? "");
            i++;
            continue;
        }
        if (depth === 0 && char === '"') {
            inQuote = !inQuote;
            output += char;
            continue;
        }
        if (!inQuote && char === "(") {
            depth++;
            output += " ";
            continue;
        }
        if (!inQuote && depth > 0 && char === ")") {
            depth--;
            continue;
        }
        if (depth === 0) output += char;
    }
    if (depth !== 0 || inQuote) return null;
    return output;
}

const splitOutsideQuotes = (value: string, separator: RegExp): string[] => {
    const parts: string[] = [];
    let current = "";
    let inQuote = false;
    for (let i = 0; i < value.length; i++) {
        const char = value[i];
        if (inQuote && char === "\\") {
            current += char + (value[i + 1] ?? "");
            i++;
            continue;
        }
        if (char === '"') inQuote = !inQuote;
        if (!inQuote && separator.test(char)) {
            parts.push(current);
            current = "";
            continue;
        }
        current += char;
    }
    parts.push(current);
    return parts.map((part) => part.trim()).filter((part) => part.length > 0);
}

const unquote = (value: string): string => {
    const trimmed = value.trim();
    if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
        return trimmed.slice(1, -1).replace(/\\(.)/g, "$1");
    }
    return trimmed;
}

const parseAuthenticationResults = (value: string): {
    authservId: string, results: AuthResult[]
} | null => {
    const stripped = stripComments(value);
    if (stripped === null) return null;
    const segments = splitOutsideQuotes(stripped, /;/);
    if (segments.length === 0) return null;
    const authservId = splitOutsideQuotes(segments[0], /\s/)[0];
    if (!authservId) return null;
    const results: AuthResult[] = [];
    for (const segment of segments.slice(1)) {
        const tokens = splitOutsideQuotes(segment, /\s/);
        if (tokens.length === 0 || tokens[0].toLowerCase() === "none") continue;
        const [methodPart, ...resultParts] = tokens[0].split("=");
        if (!methodPart || resultParts.length !== 1) return null;
        const props: Record<string, string> = {};
        for (const token of tokens.slice(1)) {
            const index = token.indexOf("=");
            if (index <= 0) continue;
            props[token.slice(0, index).toLowerCase()] = unquote(token.slice(index + 1)).toLowerCase();
        }
        results.push({
            method: methodPart.split("/")[0].toLowerCase(),
            result: unquote(resultParts[0]).toLowerCase(),
            props,
        });
    }
    return { authservId: unquote(authservId).toLowerCase(), results };
}

const extractAddress = (value: string): string | null => {
    const angle = value.match(/<([^<>]*)>\s*$/);
    const address = (angle ? angle[1] : value).trim().toLowerCase();
    if (!/^[^\s@<>,;"]+@[^\s@<>,;"]+$/.test(address)) return null;
    return address;
}

/**
 * Returns true only when Cloudflare's own Authentication-Results field shows
 * that the envelope sender passed SPF and that DMARC passed for the same
 * domain, and the message's single From header is that same address.
 */
export const isEnvelopeSenderAuthenticated = (
    rawEmail: string, envelopeFrom: string
): boolean => {
    const sender = extractAddress(envelopeFrom);
    if (!sender) return false;
    const senderDomain = sender.slice(sender.lastIndexOf("@") + 1);

    const fields = parseHeaderFields(rawEmail);

    const fromFields = fields.filter((field) => field.key === "from");
    if (fromFields.length !== 1) return false;
    if (extractAddress(fromFields[0].value) !== sender) return false;

    const authField = fields.find((field) => field.key === "authentication-results");
    if (!authField) return false;
    const parsed = parseAuthenticationResults(authField.value);
    if (!parsed || parsed.authservId !== CLOUDFLARE_AUTHSERV_ID) return false;

    const spfMailFrom = parsed.results.filter(
        (result) => result.method === "spf" && result.props["smtp.mailfrom"] !== undefined
    );
    const spfMatches = (value: string) => value.includes("@")
        ? extractAddress(value) === sender
        : value === senderDomain;
    if (spfMailFrom.length === 0
        || spfMailFrom.some((result) => result.result !== "pass" || !spfMatches(result.props["smtp.mailfrom"]))) {
        return false;
    }

    const dmarc = parsed.results.filter((result) => result.method === "dmarc");
    if (dmarc.length === 0
        || dmarc.some((result) => result.result !== "pass" || result.props["header.from"] !== senderDomain)) {
        return false;
    }

    return true;
}
