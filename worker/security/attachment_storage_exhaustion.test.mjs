/**
 * Spec for attachment presigned uploads.
 *
 * A mailbox holder must not be able to store an object larger than
 * MAX_ATTACHMENT_BYTES, more than MAX_OBJECTS_PER_MAILBOX objects, or more
 * than MAX_TOTAL_BYTES_PER_MAILBOX bytes in the shared bucket. The put-url
 * API must require contentLength and the signed URL must bind that length.
 *
 * MAX_ATTACHMENT_BYTES matches the inbound mail cutoff in
 * worker/src/email/check_attachment.ts (2 MiB).
 *
 * The local bucket checks the presigned PUT the way S3 does:
 * - SigV4 is recomputed with @smithy/signature-v4 5.3.4 (the copy resolved
 *   for @aws-sdk/s3-request-presigner 3.888.0) using uriEscapePath false,
 *   the URL path, and the signed headers. That is the canonical request
 *   produced by getSignedUrl for PutObjectCommand in this version.
 * - x-amz-checksum-crc32, when the URL carries it, is the CRC-32 that
 *   @aws-sdk/middleware-flexible-checksums 3.888.0 NodeCrc32 computes via
 *   node:zlib crc32 (same digest as @aws-crypto/crc32 5.2.0). Amazon S3
 *   PutObject rejects a mismatched checksum and does not store the body.
 *   CRC-32 is not a size limit: a body of any length can be built to match.
 * The stand-in adds no size or object-count limit of its own.
 */

import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { createServer } from "node:http";
import { after, before, test } from "node:test";
import { crc32 as zlibCrc32 } from "node:zlib";

const requireFromSignatureV4 = createRequire(new URL(
    "../node_modules/.pnpm/@smithy+signature-v4@5.3.4/node_modules/@smithy/signature-v4/dist-cjs/index.js",
    import.meta.url,
));
const { SignatureV4 } = requireFromSignatureV4("@smithy/signature-v4");
const { HttpRequest } = requireFromSignatureV4("@smithy/protocol-http");
const requireFromHash = createRequire(new URL(
    "../node_modules/.pnpm/@smithy+hash-node@4.2.4/node_modules/@smithy/hash-node/dist-cjs/index.js",
    import.meta.url,
));
const { Hash } = requireFromHash("@smithy/hash-node");

const MAX_ATTACHMENT_BYTES = 2 * 1024 * 1024;
const MAX_OBJECTS_PER_MAILBOX = 8;
const MAX_TOTAL_BYTES_PER_MAILBOX = 4 * 1024 * 1024;

const TEST_ACCESS_KEY_ID = "test-access-key";
const TEST_SECRET_ACCESS_KEY = "test-secret-key";
const TEST_JWT_SECRET = "test-jwt-secret";
const BUCKET = "mailbox-bucket";

const SIGNATURE_QUERY = new Set([
    "x-amz-algorithm",
    "x-amz-credential",
    "x-amz-date",
    "x-amz-expires",
    "x-amz-signedheaders",
    "x-amz-signature",
    "x-amz-security-token",
]);

const worker = (await import("../src/worker.ts")).default;

const objects = new Map();
let server;
let endpoint;

function crc32(buffer) {
    return zlibCrc32(buffer) >>> 0;
}

function craftBodyWithCrc(length, targetCrc) {
    if (length < 4) {
        throw new Error("CRC32 crafting needs at least 4 bytes");
    }
    const body = Buffer.alloc(length, 0x61);
    body.fill(0, length - 4, length);
    const zero = Buffer.alloc(length);
    const crcZero = crc32(zero);
    const linear = (buffer) => (crc32(buffer) ^ crcZero) >>> 0;
    const need = (((targetCrc >>> 0) ^ crcZero) ^ linear(body)) >>> 0;
    const column = new Array(32);
    for (let bit = 0; bit < 32; bit += 1) {
        const message = Buffer.alloc(length);
        message[length - 4 + (bit >> 3)] = 1 << (bit & 7);
        column[bit] = linear(message);
    }
    const rows = new Array(32);
    for (let rowIndex = 0; rowIndex < 32; rowIndex += 1) {
        let row = 0n;
        for (let columnIndex = 0; columnIndex < 32; columnIndex += 1) {
            if ((column[columnIndex] >>> rowIndex) & 1) {
                row |= 1n << BigInt(columnIndex);
            }
        }
        if ((need >>> rowIndex) & 1) {
            row |= 1n << 32n;
        }
        rows[rowIndex] = row;
    }
    const pivotOfColumn = new Array(32).fill(-1);
    let pivotRow = 0;
    for (let columnIndex = 0; columnIndex < 32 && pivotRow < 32; columnIndex += 1) {
        let selected = -1;
        for (let rowIndex = pivotRow; rowIndex < 32; rowIndex += 1) {
            if ((rows[rowIndex] >> BigInt(columnIndex)) & 1n) {
                selected = rowIndex;
                break;
            }
        }
        if (selected < 0) {
            continue;
        }
        [rows[pivotRow], rows[selected]] = [rows[selected], rows[pivotRow]];
        for (let rowIndex = 0; rowIndex < 32; rowIndex += 1) {
            if (rowIndex !== pivotRow && ((rows[rowIndex] >> BigInt(columnIndex)) & 1n)) {
                rows[rowIndex] ^= rows[pivotRow];
            }
        }
        pivotOfColumn[columnIndex] = pivotRow;
        pivotRow += 1;
    }
    for (const row of rows) {
        const coefficients = row & ((1n << 32n) - 1n);
        const extra = (row >> 32n) & 1n;
        if (coefficients === 0n && extra === 1n) {
            throw new Error("CRC32 system has no solution");
        }
    }
    let bits = 0;
    for (let columnIndex = 0; columnIndex < 32; columnIndex += 1) {
        const rowIndex = pivotOfColumn[columnIndex];
        if (rowIndex >= 0 && ((rows[rowIndex] >> 32n) & 1n) === 1n) {
            bits |= 1 << columnIndex;
        }
    }
    for (let bit = 0; bit < 32; bit += 1) {
        if ((bits >>> bit) & 1) {
            body[length - 4 + (bit >> 3)] |= 1 << (bit & 7);
        }
    }
    if (crc32(body) !== (targetCrc >>> 0)) {
        throw new Error("crafted body does not have the requested CRC32");
    }
    return body;
}

function crcFromChecksum(value) {
    const bytes = Buffer.from(value, "base64");
    if (bytes.length !== 4) {
        throw new Error("x-amz-checksum-crc32 is not 4 bytes");
    }
    return bytes.readUInt32BE(0);
}

function bodyForSignedUrl(url, length) {
    const checksum = url.searchParams.get("x-amz-checksum-crc32");
    if (!checksum) {
        return Buffer.alloc(length, 0x61);
    }
    return craftBodyWithCrc(length, crcFromChecksum(checksum));
}

function signingDateFromAmz(amzDate) {
    return new Date(Date.UTC(
        Number(amzDate.slice(0, 4)),
        Number(amzDate.slice(4, 6)) - 1,
        Number(amzDate.slice(6, 8)),
        Number(amzDate.slice(9, 11)),
        Number(amzDate.slice(11, 13)),
        Number(amzDate.slice(13, 15)),
    ));
}

async function signatureMatches(url, requestHeaders) {
    const credential = url.searchParams.get("X-Amz-Credential") || "";
    const credentialParts = credential.split("/");
    const region = credentialParts[2];
    const service = credentialParts[3];
    const headers = {};
    const query = {};
    for (const [name, value] of url.searchParams) {
        const lower = name.toLowerCase();
        if (SIGNATURE_QUERY.has(lower)) {
            continue;
        }
        if (lower.startsWith("x-amz-")) {
            headers[name] = value;
        } else {
            query[name] = value;
        }
    }
    const signedHeaders = (url.searchParams.get("X-Amz-SignedHeaders") || "").split(";").filter(Boolean);
    for (const name of signedHeaders) {
        if (name === "host") {
            headers.host = url.host;
            continue;
        }
        const value = requestHeaders[name];
        if (value == null) {
            return false;
        }
        headers[name] = value;
    }
    const request = new HttpRequest({
        method: "PUT",
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port ? Number(url.port) : undefined,
        path: url.pathname,
        headers,
        query,
    });
    const signer = new SignatureV4({
        credentials: {
            accessKeyId: TEST_ACCESS_KEY_ID,
            secretAccessKey: TEST_SECRET_ACCESS_KEY,
        },
        region,
        service,
        sha256: Hash.bind(null, "sha256"),
        uriEscapePath: false,
    });
    const presigned = await signer.presign(request, {
        expiresIn: Number(url.searchParams.get("X-Amz-Expires")),
        signingDate: signingDateFromAmz(url.searchParams.get("X-Amz-Date")),
        unsignableHeaders: new Set(["content-type"]),
    });
    return presigned.query["X-Amz-Signature"] === url.searchParams.get("X-Amz-Signature");
}

function checksumMatches(url, body) {
    const checksum = url.searchParams.get("x-amz-checksum-crc32");
    if (!checksum) {
        return true;
    }
    const digest = Buffer.alloc(4);
    digest.writeUInt32BE(crc32(body), 0);
    return digest.toString("base64") === checksum;
}

function createDb() {
    const addresses = new Map();
    let nextId = 1;
    return {
        prepare(sql) {
            const statement = {
                bind(...params) {
                    return {
                        async run() {
                            if (sql.startsWith("INSERT INTO address")) {
                                const name = params[0];
                                if (addresses.has(name)) {
                                    throw new Error("UNIQUE constraint failed");
                                }
                                addresses.set(name, nextId);
                                nextId += 1;
                                return { success: true };
                            }
                            return { success: true };
                        },
                        async first() {
                            if (sql.includes("FROM settings")) {
                                return null;
                            }
                            if (sql.includes("FROM address")) {
                                return addresses.get(params[0]) ?? null;
                            }
                            return null;
                        },
                    };
                },
            };
            return statement;
        },
    };
}

const env = {
    DB: createDb(),
    JWT_SECRET: TEST_JWT_SECRET,
    ENABLE_USER_CREATE_EMAIL: "true",
    PREFIX: "tmp",
    DOMAINS: ["example.test"],
    DEFAULT_DOMAINS: ["example.test"],
    S3_ENDPOINT: "",
    S3_ACCESS_KEY_ID: TEST_ACCESS_KEY_ID,
    S3_SECRET_ACCESS_KEY: TEST_SECRET_ACCESS_KEY,
    S3_BUCKET: BUCKET,
};

let mailboxCounter = 0;

async function createMailbox() {
    mailboxCounter += 1;
    const response = await worker.fetch(new Request("http://worker.test/api/new_address", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ name: `user${mailboxCounter}`, domain: "example.test" }),
    }), env);
    const text = await response.text();
    assert.equal(response.status, 200, text);
    const created = JSON.parse(text);
    assert.equal(typeof created.jwt, "string");
    assert.equal(typeof created.address, "string");
    return created;
}

function snapshot() {
    return new Map([...objects.entries()].map(([key, body]) => [key, body.length]));
}

function storedChanges(before) {
    const changes = [];
    for (const [key, body] of objects) {
        if (before.get(key) !== body.length) {
            changes.push(key);
        }
    }
    return changes;
}

async function requestPutUrl(jwt, key, contentLength) {
    const payload = { key };
    if (contentLength !== undefined) {
        payload.contentLength = contentLength;
    }
    const headers = { "content-type": "application/json" };
    if (jwt) {
        headers.authorization = `Bearer ${jwt}`;
    }
    const response = await worker.fetch(new Request("http://worker.test/api/attachment/put_url", {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
    }), env);
    const text = await response.text();
    let url = null;
    if (response.ok) {
        url = new URL(JSON.parse(text).url);
    }
    return { status: response.status, url, text };
}

async function putToSignedUrl(url, body) {
    const before = snapshot();
    const response = await fetch(url, {
        method: "PUT",
        body,
        headers: { "content-length": String(body.length) },
    });
    await response.arrayBuffer();
    return { status: response.status, stored: storedChanges(before) };
}

before(async () => {
    server = createServer(async (request, response) => {
        try {
            const chunks = [];
            for await (const chunk of request) {
                chunks.push(chunk);
            }
            const body = Buffer.concat(chunks);
            const url = new URL(request.url, `http://${request.headers.host}`);
            if (request.method !== "PUT") {
                response.writeHead(405).end();
                return;
            }
            const headers = {};
            for (const [name, value] of Object.entries(request.headers)) {
                if (typeof value === "string") {
                    headers[name] = value;
                }
            }
            const signed = await signatureMatches(url, headers);
            if (!signed || !checksumMatches(url, body)) {
                response.writeHead(403).end();
                return;
            }
            objects.set(url.pathname, body);
            response.writeHead(200).end();
        } catch (error) {
            response.writeHead(500).end(String(error && error.message));
        }
    });
    await new Promise((resolve) => {
        server.listen(0, "127.0.0.1", resolve);
    });
    endpoint = `http://127.0.0.1:${server.address().port}`;
    env.S3_ENDPOINT = endpoint;
});

after(async () => {
    if (server) {
        await new Promise((resolve) => server.close(resolve));
    }
});

test("a small attachment for one mailbox is stored", async () => {
    const mailbox = await createMailbox();
    const issued = await requestPutUrl(mailbox.jwt, "small.bin", 64);
    assert.equal(issued.status, 200, issued.text);
    const body = bodyForSignedUrl(issued.url, 64);
    const stored = await putToSignedUrl(issued.url, body);
    assert.equal(stored.stored.length, 1);
    assert.equal(objects.get(stored.stored[0]).length, 64);
});

test("an object larger than the per-file cap is not stored", async () => {
    const mailbox = await createMailbox();
    const length = MAX_ATTACHMENT_BYTES + 1;
    const issued = await requestPutUrl(mailbox.jwt, "oversize.bin", length);
    if (issued.status !== 200) {
        assert.ok(issued.status >= 400);
        return;
    }
    const body = bodyForSignedUrl(issued.url, length);
    const stored = await putToSignedUrl(issued.url, body);
    assert.deepEqual(stored.stored, []);
});

test("a put url without contentLength does not authorize an oversized object", async () => {
    const mailbox = await createMailbox();
    const length = MAX_ATTACHMENT_BYTES + 1;
    const issued = await requestPutUrl(mailbox.jwt, "missing-length.bin");
    if (issued.status !== 200) {
        assert.ok(issued.status >= 400);
        return;
    }
    const body = bodyForSignedUrl(issued.url, length);
    const stored = await putToSignedUrl(issued.url, body);
    assert.deepEqual(stored.stored, []);
});

test("a url issued for a small contentLength does not store a larger body", async () => {
    const mailbox = await createMailbox();
    const issued = await requestPutUrl(mailbox.jwt, "switched-size.bin", 64);
    if (issued.status !== 200) {
        assert.ok(issued.status >= 400);
        return;
    }
    const body = bodyForSignedUrl(issued.url, MAX_ATTACHMENT_BYTES + 1);
    const stored = await putToSignedUrl(issued.url, body);
    assert.deepEqual(stored.stored, []);
});

test("a mailbox cannot exceed the object count", async () => {
    const mailbox = await createMailbox();
    for (let index = 0; index < MAX_OBJECTS_PER_MAILBOX; index += 1) {
        const issued = await requestPutUrl(mailbox.jwt, `count-${index}.bin`, 64);
        assert.equal(issued.status, 200, issued.text);
        const stored = await putToSignedUrl(issued.url, bodyForSignedUrl(issued.url, 64));
        assert.equal(stored.stored.length, 1, `object ${index} was not stored`);
    }
    const extra = await requestPutUrl(mailbox.jwt, "count-extra.bin", 64);
    if (extra.status !== 200) {
        assert.ok(extra.status >= 400);
        return;
    }
    const stored = await putToSignedUrl(extra.url, bodyForSignedUrl(extra.url, 64));
    assert.deepEqual(stored.stored, []);
});

test("a mailbox cannot exceed the total byte quota", async () => {
    const mailbox = await createMailbox();
    const chunk = 1024 * 1024;
    const allowed = MAX_TOTAL_BYTES_PER_MAILBOX / chunk;
    for (let index = 0; index < allowed; index += 1) {
        const issued = await requestPutUrl(mailbox.jwt, `bytes-${index}.bin`, chunk);
        assert.equal(issued.status, 200, issued.text);
        const stored = await putToSignedUrl(issued.url, bodyForSignedUrl(issued.url, chunk));
        assert.equal(stored.stored.length, 1, `chunk ${index} was not stored`);
    }
    const extra = await requestPutUrl(mailbox.jwt, "bytes-extra.bin", chunk);
    if (extra.status !== 200) {
        assert.ok(extra.status >= 400);
        return;
    }
    const stored = await putToSignedUrl(extra.url, bodyForSignedUrl(extra.url, chunk));
    assert.deepEqual(stored.stored, []);
});

test("one mailbox reaching its object cap does not block another mailbox", async () => {
    const first = await createMailbox();
    for (let index = 0; index < MAX_OBJECTS_PER_MAILBOX; index += 1) {
        const issued = await requestPutUrl(first.jwt, `isolated-${index}.bin`, 64);
        if (issued.status !== 200) {
            break;
        }
        await putToSignedUrl(issued.url, bodyForSignedUrl(issued.url, 64));
    }
    const second = await createMailbox();
    const issued = await requestPutUrl(second.jwt, "own.bin", 64);
    assert.equal(issued.status, 200, issued.text);
    const stored = await putToSignedUrl(issued.url, bodyForSignedUrl(issued.url, 64));
    assert.equal(stored.stored.length, 1);
});

test("a signed url for one key does not store a different key", async () => {
    const mailbox = await createMailbox();
    const issued = await requestPutUrl(mailbox.jwt, "authorized.bin", 64);
    assert.equal(issued.status, 200, issued.text);
    const tampered = new URL(issued.url);
    tampered.pathname = tampered.pathname.replace("authorized.bin", "other.bin");
    const stored = await putToSignedUrl(tampered, bodyForSignedUrl(issued.url, 64));
    assert.deepEqual(stored.stored, []);
});

test("a request without a mailbox credential does not receive an upload url", async () => {
    const before = snapshot();
    const issued = await requestPutUrl("", "no-auth.bin", 64);
    assert.equal(issued.status, 401);
    assert.equal(issued.url, null);
    assert.deepEqual(storedChanges(before), []);
});
