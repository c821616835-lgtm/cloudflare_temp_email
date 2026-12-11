import assert from "node:assert/strict";
import { after, before, beforeEach, describe, it } from "node:test";

import { Jwt } from "hono/utils/jwt";

import {
    ACCOUNT_PASSWORD,
    FREE_ADDRESS,
    INVALID_ADDRESS_CREDENTIAL_MSG,
    JWT_SECRET,
    NEW_USER_EMAIL,
    OAUTH_CLIENT_ID,
    OAUTH_USER_EMAIL,
    OTHER_ADDRESS,
    OTHER_EMAIL,
    OTHER_RAW,
    PASSKEY_ID,
    SITE_PASSWORD,
    VICTIM_ADDRESS,
    VICTIM_EMAIL,
    VICTIM_RAW,
    WRONG_SITE_PASSWORD,
    addressJwt,
    addressUpdatedAt,
    bindingUser,
    call,
    expectRejectedForSitePassword,
    mailRaw,
    oauthCalls,
    passkeyCount,
    passkeyName,
    resetDatabase,
    seedAccounts,
    startWorker,
    useWorker,
    userCount,
} from "./site_password_harness.mjs";

describe("private site password", () => {
    let seed;
    let worker;

    before(async () => {
        worker = await startWorker("private-site", [SITE_PASSWORD]);
        useWorker(worker);
    });

    after(async () => {
        await worker.mf.dispose();
    });

    beforeEach(async () => {
        await resetDatabase();
        seed = await seedAccounts();
    });

    it("GET /api/mails without the site password is rejected", async () => {
        const credential = await addressJwt(VICTIM_ADDRESS, seed.victimAddressId);
        const response = await call("/api/mails?limit=10&offset=0", {
            authorization: `Bearer ${credential}`,
        });
        await expectRejectedForSitePassword(response);
    });

    it("GET /open_api/settings reports that the site password is required and still responds", async () => {
        const hidden = await call("/open_api/settings");
        assert.equal(hidden.status, 200);
        const hiddenBody = await hidden.json();
        assert.equal(hiddenBody.needAuth, true);

        const shown = await call("/open_api/settings", { sitePassword: SITE_PASSWORD });
        assert.equal(shown.status, 200);
        const shownBody = await shown.json();
        assert.equal(shownBody.needAuth, false);
    });

    it("GET /user_api/open_settings stays available without the site password", async () => {
        const response = await call("/user_api/open_settings");
        assert.equal(response.status, 200);
        const body = await response.json();
        assert.equal(body.enable, true);
    });

    it("POST /user_api/login without the site password is rejected and returns no token", async () => {
        const response = await call("/user_api/login", {
            method: "POST",
            body: { email: VICTIM_EMAIL, password: ACCOUNT_PASSWORD },
        });
        const text = await response.clone().text();
        assert.equal(text.includes("\"jwt\""), false);
        await expectRejectedForSitePassword(response);
    });

    it("POST /user_api/login with the wrong site password is rejected", async () => {
        const response = await call("/user_api/login", {
            method: "POST",
            sitePassword: WRONG_SITE_PASSWORD,
            body: { email: VICTIM_EMAIL, password: ACCOUNT_PASSWORD },
        });
        await expectRejectedForSitePassword(response);
    });

    it("POST /user_api/register without the site password does not create an account", async () => {
        const beforeCount = await userCount(NEW_USER_EMAIL);
        const response = await call("/user_api/register", {
            method: "POST",
            body: { email: NEW_USER_EMAIL, password: ACCOUNT_PASSWORD },
        });
        assert.equal(await userCount(NEW_USER_EMAIL), beforeCount);
        await expectRejectedForSitePassword(response);
    });

    it("POST /user_api/verify_code without the site password is rejected", async () => {
        const response = await call("/user_api/verify_code", {
            method: "POST",
            body: { email: NEW_USER_EMAIL },
        });
        await expectRejectedForSitePassword(response);
    });

    it("GET /user_api/mails without the site password does not return raw messages", async () => {
        const response = await call("/user_api/mails?limit=10&offset=0", {
            token: seed.victimToken,
        });
        const text = await response.clone().text();
        assert.equal(text.includes(VICTIM_RAW), false);
        assert.equal(text.includes(OTHER_RAW), false);
        await expectRejectedForSitePassword(response);
    });

    it("DELETE /user_api/mails/:id without the site password does not delete the message", async () => {
        const response = await call(`/user_api/mails/${seed.mailId}`, {
            method: "DELETE",
            token: seed.victimToken,
        });
        assert.equal(await mailRaw(seed.mailId), VICTIM_RAW);
        await expectRejectedForSitePassword(response);
    });

    it("GET /user_api/bind_address_jwt/:id without the site password does not mint a mailbox credential", async () => {
        const response = await call(`/user_api/bind_address_jwt/${seed.victimAddressId}`, {
            token: seed.victimToken,
        });
        const text = await response.clone().text();
        assert.equal(text.includes("\"jwt\""), false);
        await expectRejectedForSitePassword(response);
    });

    it("GET /user_api/bind_address without the site password does not list addresses", async () => {
        const response = await call("/user_api/bind_address", {
            token: seed.victimToken,
        });
        await expectRejectedForSitePassword(response);
    });

    it("GET /user_api/settings without the site password does not refresh the session or touch addresses", async () => {
        const beforeUpdated = await addressUpdatedAt(seed.victimAddressId);
        const response = await call("/user_api/settings", {
            token: seed.victimToken,
        });
        assert.equal(await addressUpdatedAt(seed.victimAddressId), beforeUpdated);
        await expectRejectedForSitePassword(response);
    });

    it("POST /user_api/bind_address without the site password does not bind an address", async () => {
        const credential = await addressJwt(FREE_ADDRESS, seed.freeAddressId);
        const response = await call("/user_api/bind_address", {
            method: "POST",
            token: seed.victimToken,
            authorization: `Bearer ${credential}`,
        });
        assert.equal(await bindingUser(seed.freeAddressId), null);
        await expectRejectedForSitePassword(response);
    });

    it("POST /user_api/unbind_address without the site password does not unbind", async () => {
        const response = await call("/user_api/unbind_address", {
            method: "POST",
            token: seed.victimToken,
            body: { address_id: seed.victimAddressId },
        });
        assert.equal(await bindingUser(seed.victimAddressId), seed.victimId);
        await expectRejectedForSitePassword(response);
    });

    it("POST /user_api/transfer_address without the site password does not transfer", async () => {
        const response = await call("/user_api/transfer_address", {
            method: "POST",
            token: seed.victimToken,
            body: { address_id: seed.victimAddressId, target_user_email: OTHER_EMAIL },
        });
        assert.equal(await bindingUser(seed.victimAddressId), seed.victimId);
        await expectRejectedForSitePassword(response);
    });

    it("POST /user_api/passkey/authenticate_request without the site password does not start a ceremony", async () => {
        const response = await call("/user_api/passkey/authenticate_request", {
            method: "POST",
            body: { domain: "example.test" },
        });
        await expectRejectedForSitePassword(response);
    });

    it("POST /user_api/passkey/authenticate_response without the site password does not return a token", async () => {
        const response = await call("/user_api/passkey/authenticate_response", {
            method: "POST",
            body: {},
        });
        await expectRejectedForSitePassword(response);
    });

    it("GET /user_api/passkey without the site password does not list passkeys", async () => {
        const response = await call("/user_api/passkey", {
            token: seed.victimToken,
        });
        await expectRejectedForSitePassword(response);
    });

    it("POST /user_api/passkey/rename without the site password does not rename", async () => {
        const response = await call("/user_api/passkey/rename", {
            method: "POST",
            token: seed.victimToken,
            body: { passkey_id: PASSKEY_ID, passkey_name: "renamed" },
        });
        assert.equal(await passkeyName(PASSKEY_ID), "original-name");
        await expectRejectedForSitePassword(response);
    });

    it("DELETE /user_api/passkey/:id without the site password does not delete the passkey", async () => {
        const beforeCount = await passkeyCount();
        const response = await call(`/user_api/passkey/${PASSKEY_ID}`, {
            method: "DELETE",
            token: seed.victimToken,
        });
        assert.equal(await passkeyCount(), beforeCount);
        assert.equal(await passkeyName(PASSKEY_ID), "original-name");
        await expectRejectedForSitePassword(response);
    });

    it("POST /user_api/passkey/register_request without the site password does not start registration", async () => {
        const response = await call("/user_api/passkey/register_request", {
            method: "POST",
            token: seed.victimToken,
            body: { domain: "example.test" },
        });
        await expectRejectedForSitePassword(response);
    });

    it("POST /user_api/passkey/register_response without the site password does not store a passkey", async () => {
        const beforeCount = await passkeyCount();
        const response = await call("/user_api/passkey/register_response", {
            method: "POST",
            token: seed.victimToken,
            body: {},
        });
        assert.equal(await passkeyCount(), beforeCount);
        await expectRejectedForSitePassword(response);
    });

    it("GET /user_api/oauth2/login_url without the site password does not return an authorization url", async () => {
        const response = await call(
            `/user_api/oauth2/login_url?clientID=${OAUTH_CLIENT_ID}&state=state-placeholder`
        );
        await expectRejectedForSitePassword(response);
    });

    it("POST /user_api/oauth2/callback without the site password does not call the identity provider or create a user", async () => {
            const response = await call("/user_api/oauth2/callback", {
                method: "POST",
                body: { clientID: OAUTH_CLIENT_ID, code: "code-placeholder" },
            });
            assert.deepEqual(oauthCalls(), []);
            assert.equal(await userCount(OAUTH_USER_EMAIL), 0);
            await expectRejectedForSitePassword(response);
    });

    it("with the site password, login returns a token and that account's raw mail", async () => {
        const login = await call("/user_api/login", {
            method: "POST",
            sitePassword: SITE_PASSWORD,
            body: { email: VICTIM_EMAIL, password: ACCOUNT_PASSWORD },
        });
        assert.equal(login.status, 200);
        const loginBody = await login.json();
        assert.equal(typeof loginBody.jwt, "string");

        const mails = await call("/user_api/mails?limit=10&offset=0", {
            token: loginBody.jwt,
            sitePassword: SITE_PASSWORD,
        });
        assert.equal(mails.status, 200);
        const body = await mails.json();
        const raws = (body.results ?? []).map((item) => item.raw);
        assert.ok(raws.includes(VICTIM_RAW));
        assert.equal(raws.includes(OTHER_RAW), false);
    });

    it("with the site password, the mailbox credential reads that address through /api/mails and not another account", async () => {
        const issued = await call(`/user_api/bind_address_jwt/${seed.victimAddressId}`, {
            token: seed.victimToken,
            sitePassword: SITE_PASSWORD,
        });
        assert.equal(issued.status, 200);
        const issuedBody = await issued.json();
        assert.equal(typeof issuedBody.jwt, "string");
        const payload = await Jwt.verify(issuedBody.jwt, JWT_SECRET, "HS256");
        assert.equal(payload.address, VICTIM_ADDRESS);
        assert.equal(String(payload.address_id), String(seed.victimAddressId));

        const ownMails = await call("/api/mails?limit=10&offset=0", {
            sitePassword: SITE_PASSWORD,
            authorization: `Bearer ${issuedBody.jwt}`,
        });
        assert.equal(ownMails.status, 200);
        const ownBody = await ownMails.json();
        const raws = (ownBody.results ?? []).map((item) => item.raw);
        const addresses = (ownBody.results ?? []).map((item) => item.address);
        assert.ok(raws.includes(VICTIM_RAW));
        assert.equal(addresses.includes(OTHER_ADDRESS), false);

        const otherCredential = await call(`/user_api/bind_address_jwt/${seed.otherAddressId}`, {
            token: seed.victimToken,
            sitePassword: SITE_PASSWORD,
        });
        assert.equal(otherCredential.status, 400);
        assert.equal((await otherCredential.text()).includes("jwt"), false);
    });
});

describe("unset site password", () => {
    let worker;

    before(async () => {
        worker = await startWorker("public-site");
        useWorker(worker);
    });

    after(async () => {
        await worker.mf.dispose();
    });

    beforeEach(async () => {
        await resetDatabase();
    });

    it("without PASSWORDS, login and mailbox reads do not require the site password header", async () => {
        await seedAccounts();
        const login = await call("/user_api/login", {
            method: "POST",
            body: { email: VICTIM_EMAIL, password: ACCOUNT_PASSWORD },
        });
        assert.equal(login.status, 200);
        const loginBody = await login.json();
        assert.equal(typeof loginBody.jwt, "string");

        const mails = await call("/user_api/mails?limit=10&offset=0", {
            token: loginBody.jwt,
        });
        assert.equal(mails.status, 200);
        const body = await mails.json();
        const raws = (body.results ?? []).map((item) => item.raw);
        assert.ok(raws.includes(VICTIM_RAW));
    });

    it("without PASSWORDS, /api/mails is not rejected for a missing site password", async () => {
        const response = await call("/api/mails?limit=10&offset=0");
        assert.equal(response.status, 401);
        assert.equal(await response.text(), INVALID_ADDRESS_CREDENTIAL_MSG);
    });
});
