import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { test } from "node:test";
import { createClient } from "redis";
import { createRelayApp } from "../src/app.js";
import { createAccessStore } from "../src/accessStore.js";
import { RelayAuth } from "../src/auth.js";
import { readConfig } from "../src/config.js";
import { createReceiptStore, receiptKey } from "../src/store.js";

test("compiled CLI issues credentials, signs a test push and revokes access without sending to real providers", async () => {
  if (!process.env.TEST_REDIS_URL) throw new Error("Set TEST_REDIS_URL to an isolated test Redis URL.");
  const directory = await mkdtemp(join(tmpdir(), "refract-relay-cli-"));
  const clientPath = join(directory, "client.json");
  const privatePath = join(directory, "backend.pem");
  const publicPath = join(directory, "backend-public.pem");
  const devicePath = join(directory, "device.json");
  const keys = generateKeyPairSync("ed25519");
  await writeFile(privatePath, keys.privateKey.export({ format: "pem", type: "pkcs8" }), { mode: 0o600 });
  await writeFile(publicPath, keys.publicKey.export({ format: "pem", type: "spki" }));
  await writeFile(
    devicePath,
    JSON.stringify({ platform: "android", token: "synthetic-fcm-token", applicationId: "chat.refract.app" }),
  );
  const env = {
    ...process.env,
    REDIS_URL: process.env.TEST_REDIS_URL,
    JWT_SECRET: "synthetic-test-secret-at-least-32-characters",
    RELAY_ISSUER: "https://relay.example.org",
  };
  const run = (args: string[]) =>
    promisify(execFile)(process.execPath, ["dist/cli.js", ...args], { env, timeout: 10000 });
  const redis = createClient({
    RESP: 2,
    url: process.env.TEST_REDIS_URL,
    socket: { connectTimeout: 2000, reconnectStrategy: false },
  });
  redis.on("error", () => {});
  let tokenId: string | undefined;
  let receiptId: string | undefined;
  let server: ReturnType<typeof createServer> | undefined;
  let sends = 0;
  try {
    const issued = await run(["issue-token", "cli.example.test", "--public-key-file", publicPath, "--out", clientPath]);
    const credentials = JSON.parse(await readFile(clientPath, "utf8"));
    tokenId = credentials.tokenId;
    assert.equal(issued.stdout.includes(credentials.token), false, "--out does not print the JWT");
    await redis.connect();
    const config = readConfig({ JWT_SECRET: env.JWT_SECRET, RELAY_ISSUER: env.RELAY_ISSUER });
    const auth = new RelayAuth(config, createAccessStore(redis));
    assert.equal((await auth.authenticate(credentials.token)).instance, "cli.example.test");
    server = createServer(
      createRelayApp(
        config,
        createReceiptStore(redis, 60),
        {
          android: {
            async send() {
              sends++;
              return { status: "accepted", providerId: "fake-provider-id" };
            },
          },
        },
        auth,
      ),
    );
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    const args = [
      "test-push",
      "--client-file",
      clientPath,
      "--private-key-file",
      privatePath,
      "--device-file",
      devicePath,
      "--url",
      `http://127.0.0.1:${address.port}`,
    ];
    // A backend/test client has its issued credential and identity key, never the relay signing secret.
    const dry = await promisify(execFile)(process.execPath, ["dist/cli.js", ...args, "--dry-run"], {
      env: { ...env, JWT_SECRET: "" },
      timeout: 10000,
    });
    assert.match(dry.stdout, /No notification was sent/);
    assert.equal(sends, 0);
    const sent = JSON.parse((await run(args)).stdout);
    receiptId = sent.receipt.id;
    assert.equal(sent.receipt.acceptedCount, 1);
    assert.equal(sends, 1);
    // Usage is written once the response has been sent.
    const store = createAccessStore(redis);
    for (let attempt = 0; attempt < 100 && !(await store.getUsage(tokenId!)); attempt++) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    const listed = async () =>
      (JSON.parse((await run(["list-tokens"])).stdout) as any[]).find((token) => token.tokenId === tokenId);
    const active = await listed();
    assert.equal(active.status, "active");
    assert.equal(active.instance, "cli.example.test");
    assert.deepEqual([active.usage.lastIp, active.usage.requests, active.usage.accepted], ["127.0.0.1", 1, 1]);
    await run(["revoke-token", tokenId!]);
    await assert.rejects(auth.authenticate(credentials.token));
    assert.equal((await listed()).status, "revoked");
  } finally {
    if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
    if (redis.isReady && tokenId) {
      const nonces = await redis.keys(`push:nonce:${tokenId}:*`);
      await redis.del([
        `push:token:${tokenId}`,
        `push:usage:${tokenId}`,
        `push:usage:${tokenId}:ips`,
        `push:rate:${tokenId}:requests`,
        `push:rate:${tokenId}:devices`,
        ...nonces,
        ...(receiptId ? [receiptKey(receiptId, "cli.example.test")] : []),
      ]);
    }
    if (redis.isOpen) await redis.quit();
    await rm(directory, { recursive: true, force: true });
  }
});
