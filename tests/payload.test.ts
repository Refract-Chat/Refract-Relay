import assert from "node:assert/strict";
import { test } from "node:test";
import { APNS_PLACEHOLDER_BODY, PUSH_TTL_SECONDS, apnsPayload, fcmPayload } from "../src/payload.js";
import { describeConfig, readConfig } from "../src/config.js";
import { validatePushRequest } from "../src/validation.js";

const CIPHERTEXT = "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQ-_-_";
const input = {
  pushes: [
    {
      deviceId: "11111111111111111111111111111111",
      platform: "android",
      applicationId: "chat.refract.app",
      token: "synthetic-fcm-token",
      payload: CIPHERTEXT,
      // the relay forwards only the fields it knows
      notification: { title: "leak" },
      aps: { malicious: true },
    },
  ],
};

test("FCM gets a data-only message: the ciphertext and the authenticated instance, nothing readable", () => {
  const { pushes } = validatePushRequest(input, ["chat.refract.app"], "chat.example.test");
  const message = fcmPayload(pushes[0], "chat.example.test");
  assert.equal("notification" in message, false);
  assert.deepEqual(message.data, { payload: CIPHERTEXT, instance: "chat.example.test" });
  assert.equal(message.android!.priority, "high");
  assert.equal(message.android!.ttl, PUSH_TTL_SECONDS * 1000);
  assert.equal(message.android!.restrictedPackageName, "chat.refract.app");
  assert.equal("notification" in message.android!, false);
});

test("APNs gets a placeholder alert the app's extension rewrites, plus the ciphertext", () => {
  const { pushes } = validatePushRequest(input, ["chat.refract.app"], "chat.example.test");
  const payload = JSON.parse(apnsPayload(pushes[0], "chat.example.test"));
  assert.deepEqual(payload, {
    aps: { alert: { body: APNS_PLACEHOLDER_BODY }, "mutable-content": 1, sound: "default" },
    payload: CIPHERTEXT,
    instance: "chat.example.test",
  });
});

test("pushes need base64url ciphertext and fit the provider limit", () => {
  const bad = (payload: unknown) => ({ pushes: [{ ...input.pushes[0], payload }] });
  for (const payload of [undefined, "", "not base64!", 42, "a".repeat(3801)])
    assert.throws(() => validatePushRequest(bad(payload), ["chat.refract.app"], "chat.example.test"), /payload/);
  assert.ok(validatePushRequest(bad("a".repeat(3800)), ["chat.refract.app"], "chat.example.test"));
});

test("configuration fails clearly for missing auth and incomplete credentials", () => {
  const base = {
    JWT_SECRET: "synthetic-test-secret-at-least-32-characters",
    RELAY_ISSUER: "https://relay.example.org",
  };
  assert.throws(() => readConfig({ RELAY_ISSUER: base.RELAY_ISSUER }), /JWT_SECRET/);
  assert.throws(() => readConfig({ ...base, JWT_SECRET: "too-short" }), /JWT_SECRET/);
  assert.equal(readConfig(base).issuer, "https://relay.example.org");
  assert.throws(() => readConfig({ JWT_SECRET: base.JWT_SECRET }), /RELAY_ISSUER/);
  assert.throws(() => readConfig({ ...base, RELAY_ISSUER: "invalid" }), /RELAY_ISSUER/);
  assert.equal(readConfig(base).fcmEnabled, false);
  assert.equal(readConfig({ ...base, GOOGLE_APPLICATION_CREDENTIALS: "/synthetic/key.json" }).fcmEnabled, true);
  assert.throws(() => readConfig({ ...base, FCM_ENABLED: "yes" }), /FCM_ENABLED/);
  assert.throws(() => readConfig({ ...base, FCM_ENABLED: "true" }), /GOOGLE_APPLICATION_CREDENTIALS/);
  assert.equal(
    readConfig({ ...base, FCM_ENABLED: "true", GOOGLE_APPLICATION_CREDENTIALS: "key.json" }).fcmCredentialsFile,
    "key.json",
  );
  assert.throws(() => readConfig({ ...base, REDIS_URL: "http://127.0.0.1:6379" }), /REDIS_URL/);
  assert.throws(() => readConfig({ ...base, LOG_LEVEL: "verbose" }), /LOG_LEVEL/);
  assert.equal(readConfig({ ...base, NODE_ENV: "production" }).logLevel, "info");
  assert.equal(readConfig({ ...base, NODE_ENV: "development" }).logLevel, "debug");
  assert.equal(readConfig({ ...base, NODE_ENV: "production", LOG_LEVEL: "warn" }).logLevel, "warn");
  assert.throws(() => readConfig({ ...base, APNS_KEY_ID: "KEY1234567" }), /together/);
  assert.throws(() => readConfig({ ...base, PORT: "0" }), /PORT/);
  assert.throws(() => readConfig({ ...base, APNS_DEFAULT_ENVIRONMENT: "other" }), /APNS_DEFAULT_ENVIRONMENT/);
});

test("the startup configuration summary omits secret values", () => {
  const secret = "synthetic-test-secret-at-least-32-characters";
  const summary = describeConfig(
    readConfig({
      JWT_SECRET: secret,
      RELAY_ISSUER: "https://relay.example.org",
      REDIS_URL: "redis://relay:hunter2@redis:6379/0",
    }),
  );
  assert.equal(summary.jwtSecretLength, secret.length);
  assert.equal(summary.redis, "redis://redis:6379/0");
  assert.equal(JSON.stringify(summary).includes(secret), false);
  assert.equal(JSON.stringify(summary).includes("hunter2"), false);
});

test("APNs native tokens remain valid at variable byte lengths", () => {
  for (const length of [64, 100]) {
    const body = structuredClone(input);
    body.pushes[0].platform = "ios";
    body.pushes[0].token = "a".repeat(length);
    assert.equal(validatePushRequest(body, ["chat.refract.app"], "chat.example.test").pushes[0].token.length, length);
  }
});
