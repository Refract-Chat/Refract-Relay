import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { createClient } from "redis";
import { createReceiptStore, receiptKey } from "../src/store.js";
import type { IPushRelayReceipt } from "@refract-chat/sdk";
import { USAGE_ADDRESSES, createAccessStore } from "../src/accessStore.js";

test("Redis persists receipts with expiry and returns null after expiration", async () => {
  if (!process.env.TEST_REDIS_URL) throw new Error("Set TEST_REDIS_URL to an isolated test Redis URL.");
  const client = createClient({
    RESP: 2,
    url: process.env.TEST_REDIS_URL,
    socket: { connectTimeout: 2000, reconnectStrategy: false },
  });
  client.on("error", () => {});
  const receipt: IPushRelayReceipt = {
    id: randomUUID(),
    status: "complete",
    createdAt: new Date().toISOString(),
    completedAt: new Date().toISOString(),
    acceptedCount: 1,
    failedCount: 0,
    results: [
      { deviceId: "synthetic-device", platform: "android", status: "accepted", providerId: "synthetic-provider-id" },
    ],
  };
  try {
    await client.connect();
    const store = createReceiptStore(client, 1);
    await store.ping();
    await store.save(receipt, "test.example.test");
    assert.deepEqual(await store.get(receipt.id, "test.example.test"), receipt);
    assert.equal(await store.get(receipt.id, "other.example.test"), null);
    assert.ok((await client.ttl(receiptKey(receipt.id, "test.example.test"))) <= 1);
    await new Promise((resolve) => setTimeout(resolve, 1100));
    assert.equal(await store.get(receipt.id, "test.example.test"), null);
  } finally {
    if (client.isReady) await client.del(receiptKey(receipt.id, "test.example.test"));
    if (client.isOpen) await client.quit();
  }
});

test("Redis applies token quotas atomically, deduplicates nonces and revokes grants", async () => {
  if (!process.env.TEST_REDIS_URL) throw new Error("Set TEST_REDIS_URL to an isolated test Redis URL.");
  const client = createClient({
    RESP: 2,
    url: process.env.TEST_REDIS_URL,
    socket: { connectTimeout: 2000, reconnectStrategy: false },
  });
  client.on("error", () => {});
  const id = randomUUID();
  const other = randomUUID();
  try {
    await client.connect();
    const store = createAccessStore(client);
    const record = {
      id,
      instance: "test.example.test",
      publicKey: "synthetic-public-key",
      issuedAt: Math.floor(Date.now() / 1000),
      expiresAt: Math.floor(Date.now() / 1000) + 60,
      requestsPerMinute: 10,
      devicesPerMinute: 20,
    };
    await store.saveToken(record);
    assert.deepEqual(await store.getToken(id), record);
    const results = await Promise.all(Array.from({ length: 30 }, () => store.consumeRate(id, "requests", 1, 10)));
    assert.equal(results.filter((result) => result.allowed).length, 10);
    assert.equal((await store.consumeRate(other, "requests", 1, 10)).allowed, true);
    assert.equal((await store.consumeRate(id, "devices", 15, 20)).allowed, true);
    assert.equal((await store.consumeRate(id, "devices", 6, 20)).allowed, false);
    const nonce = await Promise.all([
      store.consumeNonce(id, "synthetic-nonce", 60),
      store.consumeNonce(id, "synthetic-nonce", 60),
    ]);
    assert.equal(nonce.filter(Boolean).length, 1);
    await store.revokeToken(id);
    assert.equal(await store.getToken(id), null);
  } finally {
    if (client.isReady)
      await client.del([
        `push:token:${id}`,
        `push:rate:${id}:requests`,
        `push:rate:${id}:devices`,
        `push:rate:${other}:requests`,
        `push:nonce:${id}:synthetic-nonce`,
      ]);
    if (client.isOpen) await client.quit();
  }
});

test("Redis keeps token usage and its most recent addresses until the token expires, including after revocation", async () => {
  if (!process.env.TEST_REDIS_URL) throw new Error("Set TEST_REDIS_URL to an isolated test Redis URL.");
  const client = createClient({
    RESP: 2,
    url: process.env.TEST_REDIS_URL,
    socket: { connectTimeout: 2000, reconnectStrategy: false },
  });
  client.on("error", () => {});
  const id = randomUUID();
  try {
    await client.connect();
    const store = createAccessStore(client);
    const record = {
      id,
      instance: "test.example.test",
      publicKey: "synthetic-public-key",
      issuedAt: Math.floor(Date.now() / 1000),
      expiresAt: Math.floor(Date.now() / 1000) + 60,
      requestsPerMinute: 10,
      devicesPerMinute: 20,
    };
    await store.saveToken(record);
    const count = USAGE_ADDRESSES + 5;
    for (let i = 0; i < count; i++) {
      await store.recordUsage(record, { ip: `192.0.2.${i}`, refused: i === 0, targets: 2, accepted: 1 });
      await new Promise((resolve) => setTimeout(resolve, 2));
    }
    await store.recordUsage(record, { ip: "192.0.2.10", refused: false, targets: 0, accepted: 0 });
    const usage = await store.getUsage(id);
    assert.ok(usage);
    assert.deepEqual(
      [usage.instance, usage.lastIp, usage.requests, usage.refused, usage.targets, usage.accepted],
      ["test.example.test", "192.0.2.10", count + 1, 1, count * 2, count],
    );
    assert.equal(usage.addresses.length, USAGE_ADDRESSES);
    assert.deepEqual(
      usage.addresses.slice(0, 2).map((address) => address.ip),
      ["192.0.2.10", `192.0.2.${count - 1}`],
    );
    assert.equal(
      usage.addresses.some((address) => address.ip === "192.0.2.0"),
      false,
      "the oldest are trimmed",
    );
    assert.ok(Date.parse(usage.firstSeenAt) <= Date.parse(usage.lastSeenAt));
    for (const key of [`push:usage:${id}`, `push:usage:${id}:ips`]) {
      const ttl = await client.ttl(key);
      assert.ok(ttl > 0 && ttl <= 60, "usage expires with the token");
    }
    assert.ok((await store.listTokenIds()).includes(id));
    await store.revokeToken(id);
    assert.ok((await store.listTokenIds()).includes(id), "a revoked token's usage stays reviewable");
    assert.equal((await store.getUsage(id))?.requests, count + 1);
  } finally {
    if (client.isReady) await client.del([`push:token:${id}`, `push:usage:${id}`, `push:usage:${id}:ips`]);
    if (client.isOpen) await client.quit();
  }
});
