import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID, sign, type KeyObject } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { test, type TestContext } from "node:test";
import { PUSH_RELAY_HEADERS, pushRelayRegistrationSigningString } from "@refract-chat/sdk";
import { createRelayApp } from "../src/app.js";
import { RelayAuth } from "../src/auth.js";
import { readConfig } from "../src/config.js";
import { publicDiscoveryAddress } from "../src/discovery.js";
import { publicKeyBase64 } from "../src/keys.js";
import { RelayRegistrations } from "../src/registrations.js";
import { memoryAccessStore } from "./accessFixture.js";
import { memoryRegistrationStore } from "./registrationFixture.js";
import { captureLogs } from "./logFixture.js";

const logs = captureLogs();
async function fixture(t: TestContext) {
  const config = readConfig({
    JWT_SECRET: "synthetic-test-secret-at-least-32-characters",
    RELAY_ISSUER: "https://relay.example.org",
  });
  const access = memoryAccessStore();
  const store = memoryRegistrationStore(access);
  const auth = new RelayAuth(config, access);
  const registrations = new RelayRegistrations(config, store, access, auth);
  const key = generateKeyPairSync("ed25519").privateKey;
  const input = { id: randomUUID(), instance: "chat.example.test", publicKey: publicKeyBase64(key) };
  const server = createServer(
    createRelayApp(
      config,
      {
        async ping() {},
        async save() {},
        async get() {
          return null;
        },
      },
      {},
      auth,
      registrations,
    ),
  );
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const api = async (
    endpoint: string,
    method = "GET",
    body?: unknown,
    options: {
      key?: KeyObject;
      timestamp?: string;
      nonce?: string;
      audience?: string;
      headers?: Record<string, string>;
      raw?: string;
      signedPath?: string;
    } = {},
  ) => {
    const raw = options.raw ?? (body === undefined ? "" : JSON.stringify(body));
    const timestamp = options.timestamp ?? String(Math.floor(Date.now() / 1000));
    const nonce = options.nonce ?? randomUUID();
    const signature = sign(
      null,
      Buffer.from(
        pushRelayRegistrationSigningString({
          method,
          path: options.signedPath ?? endpoint,
          instance: input.instance,
          audience: options.audience ?? config.issuer,
          timestamp,
          nonce,
          bodyHash: createHash("sha256").update(raw).digest("hex"),
        }),
      ),
      options.key ?? key,
    ).toString("base64");
    const response = await fetch(`http://127.0.0.1:${address.port}${endpoint}`, {
      method,
      body: raw || undefined,
      headers: {
        "Content-Type": "application/json",
        [PUSH_RELAY_HEADERS.instance]: input.instance,
        [PUSH_RELAY_HEADERS.timestamp]: timestamp,
        [PUSH_RELAY_HEADERS.nonce]: nonce,
        [PUSH_RELAY_HEADERS.signature]: signature,
        ...options.headers,
      },
    });
    return {
      status: response.status,
      data: (await response.json()) as any,
      retryAfter: response.headers.get("Retry-After"),
    };
  };
  const endpoint = `/api/v1/registrations/${input.id}`;
  const submit = () => api("/api/v1/registrations", "POST", input);
  return { api, input, key, auth, access, store, registrations, endpoint, submit };
}

test("enrollment is signed, pending requests cannot claim credentials, and metadata contains no secrets", async (t) => {
  const { submit, api, input, endpoint, store } = await fixture(t);
  const submitted = await submit();
  assert.equal(submitted.status, 200);
  assert.equal(submitted.data.registration.status, "pending");
  assert.equal(submitted.data.registration.id, input.id);
  assert.equal((await store.get(input.id))?.publicKey, input.publicKey);
  assert.equal(submitted.data.registration.publicKey, undefined);
  assert.equal(submitted.data.registration.requestedFrom, undefined);
  assert.equal((await api(endpoint + "/claim", "POST")).status, 409);
  assert.equal((await api(endpoint)).data.registration.status, "pending");
  assert.equal((await api("/api/v1/push", "POST", {})).status, 401);
});

test("approval verifies domain ownership, pins limits, and delivers one retryable JWT until saved acknowledgement", async (t) => {
  const { submit, api, input, endpoint, registrations, auth } = await fixture(t);
  await submit();
  await assert.rejects(
    registrations.decide(input.id, true, publicKeyBase64(generateKeyPairSync("ed25519").privateKey)),
    /does not match/,
  );
  const approved = await registrations.decide(input.id, true, input.publicKey, {
    days: 365,
    requestsPerMinute: 2,
    devicesPerMinute: 7,
  });
  const first = await api(endpoint + "/claim", "POST");
  const retry = await api(endpoint + "/claim", "POST");
  assert.equal(first.status, 200);
  assert.equal(first.data.credential.token, retry.data.credential.token);
  const grant = await auth.authenticate(first.data.credential.token);
  assert.equal(grant.requestsPerMinute, 2);
  assert.equal(grant.devicesPerMinute, 7);
  assert.equal(grant.expiresAt - grant.issuedAt, 365 * 86400);
  const status = await api(endpoint);
  assert.equal(status.data.credential, undefined);
  assert.equal((await api(endpoint + "/ack", "POST", null)).status, 400);
  assert.equal((await api(endpoint + "/ack", "POST", { tokenId: randomUUID() })).status, 400);
  assert.equal(
    (await api(endpoint + "/ack", "POST", { tokenId: approved.tokenId })).data.registration.status,
    "active",
  );
  assert.equal(
    (await api(endpoint + "/ack", "POST", { tokenId: approved.tokenId })).status,
    200,
    "lost acknowledgement is retryable",
  );
  assert.equal((await api(endpoint + "/claim", "POST")).status, 409, "acknowledged credentials are not returned again");
  assert.equal((await auth.authenticate(first.data.credential.token)).id, grant.id);
  assert.ok(
    !JSON.stringify(logs.lines()).includes(first.data.credential.token),
    "request logs do not expose credentials",
  );
});

test("fresh proofs bind request method/path/body, relay audience, instance and submitted key; replays are refused", async (t) => {
  for (const change of [
    { key: generateKeyPairSync("ed25519").privateKey },
    { timestamp: "1000000000" },
    { audience: "https://another-relay.test" },
    { signedPath: "/api/v1/registrations/fake" },
    { headers: { [PUSH_RELAY_HEADERS.instance]: "another.example.test" } },
  ]) {
    const { api, input } = await fixture(t);
    assert.equal((await api("/api/v1/registrations", "POST", input, change)).status, 401);
  }
  const { api, input, endpoint } = await fixture(t);
  const nonce = randomUUID();
  assert.equal((await api("/api/v1/registrations", "POST", input, { nonce })).status, 200);
  assert.equal((await api("/api/v1/registrations", "POST", input, { nonce })).data.error.code, "replayed_request");
  assert.equal((await api(endpoint, "GET", undefined, { key: generateKeyPairSync("ed25519").privateKey })).status, 401);
  assert.equal(
    (await api(endpoint + "/claim", "POST", undefined, { key: generateKeyPairSync("ed25519").privateKey })).status,
    401,
  );
});

test("retries deduplicate pending requests, concurrent decisions create a single grant, and renewal replaces its quota", async (t) => {
  const { api, submit, input, registrations, access, endpoint } = await fixture(t);
  await submit();
  assert.equal(
    (await api("/api/v1/registrations", "POST", { ...input, id: randomUUID() })).data.registration.id,
    input.id,
  );
  const decisions = await Promise.allSettled([
    registrations.decide(input.id, true, input.publicKey),
    registrations.decide(input.id, true, input.publicKey),
  ]);
  assert.equal(decisions.filter((result) => result.status === "fulfilled").length, 1);
  assert.equal((await access.listTokenIds()).length, 1);
  const claim = (await api(endpoint + "/claim", "POST")).data;
  await api(endpoint + "/ack", "POST", { tokenId: claim.credential.tokenId });
  const newId = randomUUID();
  assert.equal((await api("/api/v1/registrations", "POST", { ...input, id: newId })).data.registration.id, newId);
  const replacement = await registrations.decide(newId, true, input.publicKey, { requestsPerMinute: 3 });
  assert.equal(await access.getToken(claim.credential.tokenId), null);
  assert.equal((await access.getToken(replacement.tokenId!))?.requestsPerMinute, 3);
  assert.equal((await api(endpoint)).data.registration.status, "revoked");
});

test("denial is visible only to its signing instance and never grants access", async (t) => {
  const { submit, api, input, endpoint, registrations, access } = await fixture(t);
  await submit();
  await registrations.decide(input.id, false, undefined, {}, "Contact the operator to confirm your instance.");
  const denied = await api(endpoint);
  assert.equal(denied.data.registration.status, "denied");
  assert.match(denied.data.registration.reason, /Contact/);
  assert.equal((await api(endpoint + "/claim", "POST")).status, 409);
  assert.equal((await access.listTokenIds()).length, 0);
});

test("bootstrap endpoints have bounded bodies and IP limits, without requiring an issued JWT", async (t) => {
  const { api, input, endpoint, submit } = await fixture(t);
  assert.equal((await api("/api/v1/registrations", "POST", input, { raw: "{" })).status, 400);
  assert.equal((await api("/api/v1/registrations", "POST", input, { raw: "x".repeat(9000) })).status, 413);
  await submit();
  for (let i = 0; i < 60; i++) {
    const result = await api(endpoint);
    if (result.status === 429) {
      assert.equal(result.retryAfter, "60");
      return;
    }
  }
  assert.fail("Expected a registration IP rate limit.");
});

test("operator discovery rejects private, reserved and mapped addresses", () => {
  for (const address of [
    "127.0.0.1",
    "10.1.2.3",
    "169.254.169.254",
    "172.20.1.1",
    "192.168.1.1",
    "::1",
    "fc00::1",
    "fe80::1",
    "::ffff:127.0.0.1",
    "2001:db8::1",
    "2002:7f00:1::",
    "invalid",
  ])
    assert.equal(publicDiscoveryAddress(address), false, address);
  for (const address of ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"])
    assert.equal(publicDiscoveryAddress(address), true, address);
});
