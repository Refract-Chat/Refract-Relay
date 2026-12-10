import assert from "node:assert/strict";
import { generateKeyPairSync, verify } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { connect, createServer, type ServerHttp2Stream } from "node:http2";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import type { ApnsEnvironment, IPushRelayPush } from "@refract-chat/sdk";
import { ConfigurationError } from "../src/config.js";
import { apnsAuthorizationToken, ApnsProvider } from "../src/providers/apns.js";
import { captureLogs } from "./logFixture.js";

const logs = captureLogs();

test("APNs authorization uses ES256, key/team ids and the raw JWT signature format", () => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const token = apnsAuthorizationToken(privateKey, "KEY1234567", "TEAM123456", 1700000000000);
  const [header, claims, signature] = token.split(".");
  assert.deepEqual(JSON.parse(Buffer.from(header, "base64url").toString()), { alg: "ES256", kid: "KEY1234567" });
  assert.deepEqual(JSON.parse(Buffer.from(claims, "base64url").toString()), { iss: "TEAM123456", iat: 1700000000 });
  const raw = Buffer.from(signature, "base64url");
  assert.equal(raw.length, 64);
  assert.equal(
    verify("sha256", Buffer.from(`${header}.${claims}`), { key: publicKey, dsaEncoding: "ieee-p1363" }, raw),
    true,
  );
});

test("APNs HTTP/2 delivery sets topic/environment, reuses sessions and maps provider rejection", async () => {
  const directory = await mkdtemp(join(tmpdir(), "refract-apns-test-"));
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const keyFile = join(directory, "synthetic.p8");
  await writeFile(keyFile, privateKey.export({ format: "pem", type: "pkcs8" }));
  const server = createServer();
  let responseStatus = 200;
  let reason = "";
  const received: any[] = [];
  server.on("stream", (stream, headers) => {
    let body = "";
    stream.setEncoding("utf8");
    stream.on("data", (chunk) => {
      body += chunk;
    });
    stream.on("end", () => {
      received.push({ headers, body: JSON.parse(body) });
      (stream as ServerHttp2Stream).respond({ ":status": responseStatus, "apns-id": headers["apns-id"] });
      stream.end(responseStatus === 200 ? "" : JSON.stringify({ reason }));
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const environments: ApnsEnvironment[] = [];
  const provider = new ApnsProvider(
    { keyFile, keyId: "KEY1234567", teamId: "TEAM123456", environment: "production" },
    (environment) => {
      environments.push(environment);
      return connect(`http://127.0.0.1:${address.port}`);
    },
  );
  const target: IPushRelayPush = {
    deviceId: "11111111111111111111111111111111",
    platform: "ios",
    applicationId: "chat.refract.app",
    token: "a".repeat(64),
    payload: "q83vEjRWeJCrze8SNFZ4kA",
  };
  const instance = "chat.example.test";
  try {
    assert.equal((await provider.send(target, instance)).status, "accepted");
    responseStatus = 410;
    reason = "Unregistered";
    assert.deepEqual((await provider.send(target, instance)).error, {
      code: "Unregistered",
      retryable: false,
      tokenInvalid: true,
    });
    assert.deepEqual(environments, ["production"], "reuse the HTTP/2 session");
    responseStatus = 400;
    reason = "BadDeviceToken";
    assert.deepEqual((await provider.send({ ...target, apnsEnvironment: "sandbox" }, instance)).error, {
      code: "BadDeviceToken",
      retryable: false,
      tokenInvalid: false,
    });
    assert.deepEqual(environments, ["production", "sandbox"]);
    responseStatus = 503;
    reason = "ServiceUnavailable";
    assert.equal((await provider.send(target, instance)).error?.retryable, true);
    const first = received[0];
    assert.equal(first.headers[":path"], `/3/device/${target.token}`);
    assert.equal(first.headers["apns-topic"], target.applicationId);
    assert.equal(first.headers["apns-push-type"], "alert");
    assert.equal(first.headers["apns-priority"], "10");
    assert.ok(first.headers.authorization.startsWith("bearer "));
    assert.ok(Number(first.headers["apns-expiration"]) <= Math.floor(Date.now() / 1000) + 3600);
    assert.equal(first.body.aps["mutable-content"], 1);
    assert.equal(first.body.payload, target.payload);
    assert.equal(first.body.instance, instance);
    const rejection = logs.lines().find((line) => line.event === "apns_send_failed" && line.code === "BadDeviceToken");
    assert.equal(rejection?.httpStatus, 400);
    assert.equal(rejection?.environment, "sandbox");
    assert.equal(logs.text().includes(target.token), false);
  } finally {
    provider.close();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await rm(directory, { recursive: true, force: true });
  }
});

test("a missing or wrong APNs key file stops startup with a configuration error", async () => {
  const directory = await mkdtemp(join(tmpdir(), "refract-apns-test-"));
  const config = { keyId: "KEY1234567", teamId: "TEAM123456", environment: "production" as const };
  try {
    assert.throws(() => new ApnsProvider({ ...config, keyFile: join(directory, "missing.p8") }), ConfigurationError);
    const rsaFile = join(directory, "rsa.p8");
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    await writeFile(rsaFile, privateKey.export({ format: "pem", type: "pkcs8" }));
    assert.throws(() => new ApnsProvider({ ...config, keyFile: rsaFile }), /P-256/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
