import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { test, type TestContext } from "node:test";
import type { IPushRelayReceipt, IPushRelayRequest } from "@refract-chat/sdk";
import { createRelayApp } from "../src/app.js";
import { readConfig } from "../src/config.js";
import type { Providers } from "../src/providers/provider.js";
import type { ReceiptStore } from "../src/store.js";

import { RelayAuth } from "../src/auth.js";
import { signedPushHeaders } from "../src/client.js";
import { publicKeyBase64 } from "../src/keys.js";
import { memoryAccessStore } from "./accessFixture.js";
import { captureLogs } from "./logFixture.js";
import { configureLogging, defaultLogLevel } from "../src/log.js";

const logs = captureLogs();

test("unexpected failures keep credentials out of responses and debug logs", async (t) => {
  configureLogging("debug");
  t.after(() => configureLogging(defaultLogLevel()));
  const secret = "synthetic-redis-password-for-log-test";
  const { api } = await fixture(t, {
    async get() {
      throw Object.assign(new Error(`Connection refused: redis://user:${secret}@localhost:6379/0`), {
        code: "ECONNREFUSED",
      });
    },
  });
  logs.clear();
  const result = await api(`/api/v1/push/${randomUUID()}`);
  assert.equal(result.status, 503);
  assert.equal(result.data.error.code, "service_unavailable");
  assert.equal(JSON.stringify(result.data).includes(secret), false);
  assert.equal(logs.text().includes(secret), false, "debug diagnostics must not echo connection credentials");
  assert.deepEqual(
    logs.lines().find((line) => line.event === "request_failed"),
    {
      level: "error",
      event: "request_failed",
      error: "Error",
      code: "ECONNREFUSED",
    },
  );
});

export const requestBody: IPushRelayRequest = {
  pushes: [
    {
      deviceId: "11111111111111111111111111111111",
      platform: "android",
      applicationId: "chat.refract.app",
      token: "synthetic-fcm-token",
      payload: "c3ludGhldGljLWNpcGhlcnRleHQ",
    },
  ],
};

async function fixture(
  t: TestContext,
  overrides: Partial<ReceiptStore> = {},
  providers?: Providers,
  limits = {},
  env: NodeJS.ProcessEnv = {},
) {
  const saved = new Map<string, IPushRelayReceipt>();
  let sends = 0;
  const store: ReceiptStore = {
    async ping() {},
    async save(receipt, instance) {
      saved.set(`${instance}:${receipt.id}`, structuredClone(receipt));
    },
    async get(id, instance) {
      return saved.get(`${instance}:${id}`) ?? null;
    },
    ...overrides,
  };
  const delivery = providers ?? {
    android: {
      async send() {
        sends++;
        assert.equal([...saved.values()][0].status, "sending", "persist before provider submission");
        return { status: "accepted" as const, providerId: "provider-id" };
      },
    },
  };
  const config = readConfig({
    JWT_SECRET: "synthetic-test-secret-at-least-32-characters",
    RELAY_ISSUER: "https://relay.example.org",
    ...env,
  });
  const backendKey = generateKeyPairSync("ed25519").privateKey;
  const access = memoryAccessStore();
  const auth = new RelayAuth(config, access);
  const issued = await auth.issue("chat.example.test", publicKeyBase64(backendKey), limits);
  const token = issued.token;
  const headers = (body: string, method: string, path: string, bearer = token, instance = "chat.example.test") =>
    signedPushHeaders({ token: bearer, instance, audience: config.issuer, privateKey: backendKey, method, path, body });
  const server = createServer(createRelayApp(config, store, delivery, auth));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const api = async (
    path: string,
    method = "GET",
    body?: unknown,
    bearer: string | null = token,
    instance = "chat.example.test",
  ) => {
    const raw = body === undefined ? "" : JSON.stringify(body);
    const response = await fetch(`http://127.0.0.1:${address.port}${path}`, {
      method,
      headers: bearer === null ? { "Content-Type": "application/json" } : headers(raw, method, path, bearer, instance),
      body: raw || undefined,
    });
    return {
      status: response.status,
      data: (await response.json()) as any,
      retryAfter: response.headers.get("Retry-After"),
    };
  };
  return { api, saved, sends: () => sends, port: address.port, auth, access, token, headers, backendKey, issued };
}

/** Usage is recorded once the response has been sent, so poll briefly until it matches. */
async function eventually<T>(read: () => Promise<T | null>, matches: (value: T) => boolean): Promise<T> {
  for (let attempt = 0; attempt < 100; attempt++) {
    const value = await read();
    if (value && matches(value)) return value;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error("Timed out waiting for the expected value.");
}

test("HTTP send and receipt lookup are authenticated and omit tokens/content", async (t) => {
  const { api, saved, sends } = await fixture(t);
  assert.equal((await api("/healthz", "GET", undefined, null)).status, 200);
  assert.equal((await api("/readyz", "GET", undefined, null)).status, 200);
  for (const auth of [null, "wrong-key"]) {
    assert.equal((await api("/api/v1/push", "POST", requestBody, auth)).status, 401);
    assert.equal((await api(`/api/v1/push/${randomUUID()}`, "GET", undefined, auth)).status, 401);
  }
  const { status, data } = await api("/api/v1/push", "POST", requestBody);
  assert.equal(status, 200);
  assert.equal(sends(), 1);
  assert.equal(data.receipt.acceptedCount, 1);
  assert.equal(data.receiptStored, true);
  assert.equal(data.receipt.results[0].providerId, "provider-id");
  const lookup = await api(`/api/v1/push/${data.receipt.id}`);
  assert.deepEqual(lookup.data.receipt, data.receipt);
  const persisted = JSON.stringify([...saved.values()]);
  assert.equal(persisted.includes(requestBody.pushes[0].token), false);
  assert.equal(persisted.includes(requestBody.pushes[0].payload), false);
  assert.equal((await api(`/api/v1/push/${randomUUID()}`)).status, 404);
  assert.equal((await api("/api/v1/push/not-a-uuid")).status, 400);
});

test("mixed batches retain accepted and failed device results in order", async (t) => {
  const { api } = await fixture(
    t,
    {},
    {
      android: {
        async send() {
          return { status: "accepted", providerId: "fcm-id" };
        },
      },
      ios: {
        async send() {
          return { status: "failed", error: { code: "Unregistered", retryable: false, tokenInvalid: true } };
        },
      },
    },
  );
  const body = structuredClone(requestBody);
  body.pushes.push({
    deviceId: "22222222222222222222222222222222",
    platform: "ios",
    applicationId: "chat.refract.app",
    token: "a".repeat(64),
    apnsEnvironment: "sandbox",
    payload: "b3RoZXItY2lwaGVydGV4dA",
  });
  const { data } = await api("/api/v1/push", "POST", body);
  assert.equal(data.receipt.acceptedCount, 1);
  assert.equal(data.receipt.failedCount, 1);
  assert.deepEqual(
    data.receipt.results.map((result: any) => result.deviceId),
    body.pushes.map((push) => push.deviceId),
  );
  assert.equal(data.receipt.results[1].error.tokenInvalid, true);
});

test("invalid payloads and missing providers fail before storage or delivery", async (t) => {
  const { api, sends, saved } = await fixture(t);
  const push = requestBody.pushes[0];
  for (const body of [
    {},
    { pushes: [] },
    { pushes: [push, push] },
    { pushes: [push, { ...push, deviceId: "22222222222222222222222222222222" }] },
    { pushes: [{ ...push, token: "ExpoPushToken[test]" }] },
    { pushes: [{ ...push, applicationId: "other.app" }] },
    { pushes: [{ ...push, payload: undefined }] },
    { pushes: [{ ...push, payload: "plain text" }] },
    {
      pushes: Array.from({ length: 51 }, (_, index) => ({
        ...push,
        deviceId: `${index}`.padStart(32, "0"),
        token: `t${index}`,
      })),
    },
    // the old readable shape is refused outright
    { targets: [push], notification: { title: "Mention", body: "text", data: { type: "mention" } } },
  ])
    assert.equal((await api("/api/v1/push", "POST", body)).status, 400);
  assert.equal(sends(), 0);
  assert.equal(saved.size, 0);
  const missing = await fixture(t, {}, {});
  assert.equal((await missing.api("/api/v1/push", "POST", requestBody)).data.error.code, "provider_not_configured");
  assert.equal(missing.saved.size, 0);
});

test("Redis failure prevents sends and makes readiness unavailable", async (t) => {
  const { api, sends } = await fixture(t, {
    async ping() {
      throw new Error("synthetic failure");
    },
    async save() {
      throw new Error("synthetic failure");
    },
  });
  assert.equal((await api("/readyz")).status, 503);
  assert.equal((await api("/api/v1/push", "POST", requestBody)).data.error.code, "redis_unavailable");
  assert.equal(sends(), 0);
});

test("a Redis failure after acceptance returns the provider results instead of requesting a resend", async (t) => {
  const { api } = await fixture(
    t,
    {
      async save(receipt) {
        if (receipt.status === "complete") throw new Error("synthetic failure");
      },
    },
    {
      android: {
        async send() {
          return { status: "accepted", providerId: "accepted-before-redis-failure" };
        },
      },
    },
  );
  const { status, data } = await api("/api/v1/push", "POST", requestBody);
  assert.equal(status, 200);
  assert.equal(data.receiptStored, false);
  assert.equal(data.receipt.acceptedCount, 1);
});

test("malformed and oversized JSON receive bounded JSON errors", async (t) => {
  const { port, sends, headers } = await fixture(t);
  for (const [body, expected] of [
    ["{", 400],
    [JSON.stringify({ padding: "x".repeat(270000) }), 413],
  ] as const) {
    const response = await fetch(`http://127.0.0.1:${port}/api/v1/push`, {
      method: "POST",
      headers: headers(body, "POST", "/api/v1/push"),
      body,
    });
    assert.equal(response.status, expected);
    assert.equal(((await response.json()) as any).success, false);
  }
  assert.equal(sends(), 0);
});

test("JWT authorization also requires the matching backend key, exact request bytes, and a fresh nonce", async (t) => {
  const { port, headers, sends } = await fixture(t);
  const path = "/api/v1/push";
  const body = JSON.stringify(requestBody);
  const submit = (signed: Record<string, string>, raw = body, requestPath = path) =>
    fetch(`http://127.0.0.1:${port}${requestPath}`, { method: "POST", headers: signed, body: raw });
  const signature = headers(body, "POST", path);
  assert.equal(
    (await submit({ Authorization: signature.Authorization, "Content-Type": "application/json" })).status,
    401,
  );
  assert.equal((await submit({ ...signature, "refract-instance": "other.example.test" })).status, 401);
  assert.equal((await submit(signature, body + " ")).status, 401, "signature covers exact bytes");
  assert.equal((await submit(signature, body, path + "?changed=1")).status, 401, "signature covers query parameters");
  assert.equal((await submit({ ...signature, "refract-push-signature": "A".repeat(86) + "==" })).status, 401);
  assert.equal((await submit(signature)).status, 200);
  const replay = await submit(signature);
  assert.equal(replay.status, 401);
  assert.equal(((await replay.json()) as any).error.code, "replayed_request");
  assert.equal(sends(), 1);
});

test("receipt lookup stays scoped to the JWT's backend instance", async (t) => {
  const { api, auth, backendKey } = await fixture(t);
  const other = await auth.issue("other.example.test", publicKeyBase64(backendKey));
  const { data } = await api("/api/v1/push", "POST", requestBody);
  assert.equal(
    (await api(`/api/v1/push/${data.receipt.id}`, "GET", undefined, other.token)).status,
    401,
    "the instance header must also match",
  );
  assert.equal(
    (await api(`/api/v1/push/${data.receipt.id}`, "GET", undefined, other.token, "other.example.test")).status,
    404,
  );
});

test("devices receive the instance the relay authenticated, never one the body names", async (t) => {
  const instances: string[] = [];
  const { api } = await fixture(
    t,
    {},
    {
      android: {
        async send(_push, instance) {
          instances.push(instance);
          return { status: "accepted", providerId: "fcm-id" };
        },
      },
    },
  );
  const body = { pushes: [{ ...requestBody.pushes[0], instance: "evil.example.test" }] };
  assert.equal((await api("/api/v1/push", "POST", body)).status, 200);
  assert.deepEqual(instances, ["chat.example.test"]);
});

test("per-token request and device quotas return Retry-After without affecting other tokens", async (t) => {
  const requests = await fixture(t, {}, undefined, { requestsPerMinute: 2 });
  const path = `/api/v1/push/${randomUUID()}`;
  assert.equal((await requests.api(path)).status, 404);
  assert.equal((await requests.api(path)).status, 404);
  const limited = await requests.api(path);
  assert.equal(limited.status, 429);
  assert.equal(limited.retryAfter, "60");
  const replacement = await requests.auth.issue("chat.example.test", publicKeyBase64(requests.backendKey));
  assert.equal((await requests.api(path, "GET", undefined, replacement.token)).status, 404);
  const devices = await fixture(t, {}, undefined, { devicesPerMinute: 1 });
  assert.equal((await devices.api("/api/v1/push", "POST", requestBody)).status, 200);
  assert.equal((await devices.api("/api/v1/push", "POST", requestBody)).status, 429);
  assert.equal(devices.sends(), 1);
});

test("revoking a token prevents its next signed request", async (t) => {
  const { api, auth, issued, sends } = await fixture(t);
  await auth.revoke(issued.record.id);
  assert.equal((await api("/api/v1/push", "POST", requestBody)).status, 401);
  assert.equal(sends(), 0);
});

test("token usage records client addresses, believing forwarded headers only from trusted proxies", async (t) => {
  const body = JSON.stringify(requestBody);
  for (const [env, expected] of [
    [{}, "127.0.0.1"],
    // The default TRUST_PROXY_IPS (127.0.0.1, ::1) covers the test client's direct connection.
    [{ TRUST_PROXY: "true" }, "203.0.113.7"],
    [{ TRUST_PROXY: "true", TRUST_PROXY_IPS: "10.5.0.0/24" }, "127.0.0.1"],
  ] as const) {
    const { port, headers, access, issued } = await fixture(t, {}, undefined, {}, env);
    const submit = (signed: Record<string, string>) =>
      fetch(`http://127.0.0.1:${port}/api/v1/push`, {
        method: "POST",
        headers: { ...signed, "X-Forwarded-For": "198.51.100.1, 203.0.113.7" },
        body,
      });
    logs.clear();
    assert.equal((await submit(headers(body, "POST", "/api/v1/push"))).status, 200);
    let usage = await eventually(
      () => access.getUsage(issued.record.id),
      (value) => value.requests === 1,
    );
    assert.equal(usage.lastIp, expected);
    assert.deepEqual([usage.instance, usage.refused, usage.targets, usage.accepted], ["chat.example.test", 0, 1, 1]);
    assert.equal(logs.lines().find((line) => line.event === "http_request")?.ip, expected);

    // A valid JWT with a bad signature is still recorded against its token, as a refusal.
    const forged = { ...headers(body, "POST", "/api/v1/push"), "refract-push-signature": "A".repeat(86) + "==" };
    assert.equal((await submit(forged)).status, 401);
    usage = await eventually(
      () => access.getUsage(issued.record.id),
      (value) => value.requests === 2,
    );
    assert.deepEqual([usage.refused, usage.targets], [1, 1]);
    assert.deepEqual(
      usage.addresses.map((address) => address.ip),
      [expected],
    );
  }
});

test("requests and push results are logged without device tokens or notification content", async (t) => {
  const { api, port, headers } = await fixture(
    t,
    {},
    {
      android: {
        async send() {
          return {
            status: "failed",
            error: { code: "messaging/invalid-argument", retryable: false, tokenInvalid: false },
          };
        },
      },
    },
  );
  logs.clear();
  assert.equal((await api("/api/v1/push", "POST", requestBody)).status, 200);
  const lines = logs.lines();
  const request = lines.find((line) => line.event === "http_request" && line.path === "/api/v1/push");
  assert.equal(request?.status, 200);
  assert.equal(request?.instance, "chat.example.test");
  assert.ok(request?.tokenId);
  const result = lines.find((line) => line.event === "push_result");
  assert.equal(result?.level, "warn");
  assert.equal(result?.error, "messaging/invalid-argument");
  assert.match(result?.tokenHash, /^[a-f0-9]{12}$/);
  assert.equal(lines.find((line) => line.event === "push_complete")?.failed, 1);

  // Refusals carry the same error code the caller received.
  const body = JSON.stringify(requestBody);
  const refused = await fetch(`http://127.0.0.1:${port}/api/v1/push`, {
    method: "POST",
    headers: { ...headers(body, "POST", "/api/v1/push"), "refract-push-signature": "A".repeat(86) + "==" },
    body,
  });
  assert.equal(refused.status, 401);
  const refusal = logs
    .lines()
    .filter((line) => line.event === "http_request")
    .at(-1);
  assert.equal(refusal?.level, "warn");
  assert.equal(refusal?.error, "invalid_signature");

  const text = logs.text();
  assert.equal(text.includes(requestBody.pushes[0].token), false);
  assert.equal(text.includes(requestBody.pushes[0].payload), false);
});
