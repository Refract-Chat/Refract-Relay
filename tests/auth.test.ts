import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { test } from "node:test";
import { SignJWT } from "jose";
import { RelayAuth } from "../src/auth.js";
import { signedPushHeaders } from "../src/client.js";
import { readConfig } from "../src/config.js";
import { publicKeyBase64 } from "../src/keys.js";
import { memoryAccessStore } from "./accessFixture.js";

test("JWTs reject expiry, altered signatures and the wrong audience/issuer", async () => {
  const config = readConfig({
    JWT_SECRET: "synthetic-test-secret-at-least-32-characters",
    RELAY_ISSUER: "https://relay.example.org",
  });
  const auth = new RelayAuth(config, memoryAccessStore());
  const backend = generateKeyPairSync("ed25519").privateKey;
  const issued = await auth.issue("chat.example.test", publicKeyBase64(backend));
  assert.equal((await auth.authenticate(issued.token)).instance, "chat.example.test");
  const [header, payload] = issued.token.split(".");
  await assert.rejects(auth.authenticate(`${header}.${payload}.${"A".repeat(86)}`));
  const expired = await new SignJWT({ keyHash: "synthetic" })
    .setProtectedHeader({ alg: "HS256", typ: "JWT" })
    .setIssuer(config.issuer)
    .setAudience(config.issuer)
    .setSubject("chat.example.test")
    .setJti(randomUUID())
    .setIssuedAt(1)
    .setExpirationTime(2)
    .sign(new TextEncoder().encode(config.jwtSecret));
  await assert.rejects(auth.authenticate(expired));
  const other = new RelayAuth({ ...config, issuer: "https://other.example.test" }, memoryAccessStore());
  const wrong = await other.issue("chat.example.test", publicKeyBase64(backend));
  await assert.rejects(auth.authenticate(wrong.token));
});

test("a stolen JWT cannot be signed using a different backend key or a stale timestamp", async () => {
  const auth = new RelayAuth(
    readConfig({
      JWT_SECRET: "synthetic-test-secret-at-least-32-characters",
      RELAY_ISSUER: "https://relay.example.org",
    }),
    memoryAccessStore(),
  );
  const backend = generateKeyPairSync("ed25519").privateKey;
  const issued = await auth.issue("chat.example.test", publicKeyBase64(backend));
  const record = await auth.authenticate(issued.token);
  const options = {
    token: issued.token,
    instance: record.instance,
    audience: "https://relay.example.org",
    method: "GET",
    path: "/api/v1/push/id",
    body: "",
  };
  for (const change of [
    { privateKey: generateKeyPairSync("ed25519").privateKey },
    { privateKey: backend, timestamp: "1000000000" },
  ]) {
    const headers = signedPushHeaders({ ...options, ...change });
    await assert.rejects(
      auth.verifyRequest(record, issued.token, {
        ...options,
        body: Buffer.alloc(0),
        headers: Object.fromEntries(Object.entries(headers).map(([key, value]) => [key.toLowerCase(), value])),
      }),
    );
  }
});

test("issued tokens survive a restart with the same env secret and reject a changed secret", async () => {
  const config = readConfig({
    JWT_SECRET: "synthetic-test-secret-at-least-32-characters",
    RELAY_ISSUER: "https://relay.example.org",
  });
  const store = memoryAccessStore();
  const issued = await new RelayAuth(config, store).issue(
    "chat.example.test",
    publicKeyBase64(generateKeyPairSync("ed25519").privateKey),
  );
  assert.equal((await new RelayAuth(config, store).authenticate(issued.token)).id, issued.record.id);
  await assert.rejects(
    new RelayAuth({ ...config, jwtSecret: "different-test-secret-at-least-32-characters" }, store).authenticate(
      issued.token,
    ),
  );
});
