// Smoke test against a locally running relay: sends one real notification through the signed API, then reads its
// receipt back. It signs with its own throwaway Ed25519 key, approved once with the relay CLI. From relay/:
//
//   openssl genpkey -algorithm ed25519 -out scripts/test-key.pem
//   openssl pkey -in scripts/test-key.pem -pubout -out scripts/test-key.pub.pem
//   yarn build
//   yarn issue_token localhost:8778 --public-key-file scripts/test-key.pub.pem --days 7 --out scripts/test-client.json
//
//   node scripts/example.test.mjs <native device token from Settings → This device> [applicationId]
//
// applicationId defaults to the release app, chat.refract.app. Dev-client builds (APP_VARIANT=develop) are
// chat.refract.app.dev, and FCM rejects a token sent with the other package name as messaging/invalid-argument.
// The issued instance name is the one notifications claim to come from; use the host:port the phone has selected so
// tapping a notification opens it. Revoke afterwards with: yarn revoke_token <tokenId from test-client.json>

import assert from "node:assert/strict";
import { createHash, createPrivateKey, randomUUID, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { PUSH_RELAY_HEADERS, pushRelaySigningString } from "@refract-chat/sdk";

const relayUrl = "http://127.0.0.1:8780";
const platform = "android";
const applicationId = process.argv[3] ?? "chat.refract.app";
const userId = 1;
const channelId = 1;

const deviceToken = process.argv[2];
if (!deviceToken) throw new Error("Usage: node scripts/example.test.mjs <native device token> [applicationId]");

const client = JSON.parse(readFileSync(new URL("test-client.json", import.meta.url), "utf8"));
const privateKey = createPrivateKey(readFileSync(new URL("test-key.pem", import.meta.url)));

/** Sign and send one protected request; the signature covers the exact body bytes sent. */
async function relay(method, path, payload) {
  const body = payload === undefined ? "" : JSON.stringify(payload);
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonce = randomUUID();
  const signed = pushRelaySigningString({
    method,
    path,
    instance: client.instance,
    audience: client.issuer,
    token: client.token,
    timestamp,
    nonce,
    bodyHash: createHash("sha256").update(body).digest("hex"),
  });
  const response = await fetch(new URL(path, relayUrl), {
    method,
    headers: {
      Authorization: `Bearer ${client.token}`,
      ...(body ? { "Content-Type": "application/json" } : {}),
      [PUSH_RELAY_HEADERS.instance]: client.instance,
      [PUSH_RELAY_HEADERS.timestamp]: timestamp,
      [PUSH_RELAY_HEADERS.nonce]: nonce,
      [PUSH_RELAY_HEADERS.signature]: sign(null, Buffer.from(signed), privateKey).toString("base64"),
    },
    body: body || undefined,
    signal: AbortSignal.timeout(30000),
  });
  return { status: response.status, json: await response.json() };
}

test("relay is ready and the target provider is configured", async () => {
  const response = await fetch(new URL("/readyz", relayUrl), { signal: AbortSignal.timeout(5000) });
  const json = await response.json();
  assert.equal(response.status, 200, JSON.stringify(json));
  const provider = platform === "ios" ? "apns" : "fcm";
  assert.ok(json.providers[provider], `${provider} is not configured on the relay`);
});

let receiptId;

test("push is accepted by the provider", async () => {
  const { status, json } = await relay("POST", "/api/v1/push", {
    targets: [{ deviceId: randomUUID(), platform, applicationId, token: deviceToken }],
    notification: {
      title: "Refract.Chat relay test",
      body: `Sent ${new Date().toLocaleTimeString()}`,
      data: { type: "message", instanceUrl: `http://${client.instance}`, userId, channelId },
    },
  });
  assert.equal(status, 200, JSON.stringify(json));
  assert.equal(json.receipt.status, "complete");
  const [result] = json.receipt.results;
  // Acceptance means the provider took the message, not that the phone displayed it.
  assert.equal(result.status, "accepted", JSON.stringify(result.error));
  receiptId = json.receipt.id;
  console.log(`Receipt ${receiptId}, provider id ${result.providerId ?? "n/a"}. Check the device.`);
});

test("receipt can be read back", async (t) => {
  if (!receiptId) return t.skip("no receipt from the push step");
  const { status, json } = await relay("GET", `/api/v1/push/${receiptId}`);
  assert.equal(status, 200, JSON.stringify(json));
  assert.equal(json.receipt.id, receiptId);
  assert.equal(json.receipt.acceptedCount, 1);
});
