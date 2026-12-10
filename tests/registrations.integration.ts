import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { test } from "node:test";
import { createClient } from "redis";
import { PUSH_RELAY_HEADERS, pushRelayRegistrationSigningString } from "@refract-chat/sdk";
import { createRelayApp } from "../src/app.js";
import { createAccessStore } from "../src/accessStore.js";
import { RelayAuth } from "../src/auth.js";
import { readConfig } from "../src/config.js";
import { publicKeyBase64 } from "../src/keys.js";
import { createRegistrationStore, type RegistrationRecord } from "../src/registrationStore.js";
import { keyFingerprint, RelayRegistrations } from "../src/registrations.js";
import { createReceiptStore } from "../src/store.js";

test("Redis atomically deduplicates enrollment and approves one grant; compiled CLI lists, approves and denies requests", async () => {
  if (!process.env.TEST_REDIS_URL) throw new Error("Set TEST_REDIS_URL to an isolated test Redis URL.");
  const directory = await mkdtemp(join(tmpdir(), "refract-enrollment-cli-"));
  const publicPath = join(directory, "public.pem");
  const key = generateKeyPairSync("ed25519");
  await writeFile(publicPath, key.publicKey.export({ type: "spki", format: "pem" }));
  const config = readConfig({
    JWT_SECRET: "synthetic-test-secret-at-least-32-characters",
    RELAY_ISSUER: "https://relay.example.org",
  });
  const redis = createClient({
    RESP: 2,
    url: process.env.TEST_REDIS_URL,
    socket: { connectTimeout: 2000, reconnectStrategy: false },
  });
  redis.on("error", () => {});
  const instance = `enroll-${randomUUID()}.example.test`;
  const fingerprint = keyFingerprint(publicKeyBase64(key.publicKey));
  const records: RegistrationRecord[] = [];
  const tokenIds: string[] = [];
  let server: ReturnType<typeof createServer> | undefined;
  const cli = (args: string[]) =>
    promisify(execFile)(process.execPath, ["dist/cli.js", ...args], {
      timeout: 10000,
      env: {
        ...process.env,
        REDIS_URL: process.env.TEST_REDIS_URL,
        JWT_SECRET: config.jwtSecret,
        RELAY_ISSUER: config.issuer,
      },
    });
  try {
    await redis.connect();
    const access = createAccessStore(redis);
    const store = createRegistrationStore(redis);
    const auth = new RelayAuth(config, access);
    const registrations = new RelayRegistrations(config, store, access, auth);
    server = createServer(createRelayApp(config, createReceiptStore(redis, 60), {}, auth, registrations));
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    const api = async (endpoint: string, method: string, input?: unknown) => {
      const body = input === undefined ? "" : JSON.stringify(input);
      const timestamp = String(Math.floor(Date.now() / 1000));
      const nonce = randomUUID();
      const proof = pushRelayRegistrationSigningString({
        method,
        path: endpoint,
        instance,
        audience: config.issuer,
        timestamp,
        nonce,
        bodyHash: createHash("sha256").update(body).digest("hex"),
      });
      const response = await fetch(`http://127.0.0.1:${address.port}${endpoint}`, {
        method,
        body: body || undefined,
        headers: {
          "Content-Type": "application/json",
          [PUSH_RELAY_HEADERS.instance]: instance,
          [PUSH_RELAY_HEADERS.timestamp]: timestamp,
          [PUSH_RELAY_HEADERS.nonce]: nonce,
          [PUSH_RELAY_HEADERS.signature]: sign(null, Buffer.from(proof), key.privateKey).toString("base64"),
        },
      });
      return { status: response.status, data: (await response.json()) as any };
    };
    const makeRequest = async () => {
      const id = randomUUID();
      const submitted = await api("/api/v1/registrations", "POST", {
        id,
        instance,
        publicKey: publicKeyBase64(key.publicKey),
      });
      assert.equal(submitted.status, 200);
      assert.equal(submitted.data.registration.id, id);
      const record = (await store.get(id))!;
      records.push(record);
      return record;
    };
    const first = await makeRequest();
    assert.ok((await redis.ttl(`push:registration:${first.id}`)) > 0, "pending requests have finite retention");
    const race = await Promise.allSettled([
      registrations.decide(first.id, true, first.publicKey),
      registrations.decide(first.id, true, first.publicKey),
    ]);
    assert.equal(race.filter((result) => result.status === "fulfilled").length, 1);
    const winner = (await store.get(first.id))!;
    tokenIds.push(winner.tokenId!);
    assert.equal((await redis.keys(`push:instance-grant:${instance}`)).length, 1);
    const firstEndpoint = `/api/v1/registrations/${first.id}`;
    const firstClaim = await api(firstEndpoint + "/claim", "POST");
    await api(firstEndpoint + "/ack", "POST", { tokenId: winner.tokenId });
    const second = await makeRequest();
    const listed = JSON.parse((await cli(["list-requests"])).stdout) as RegistrationRecord[];
    const own = listed.filter((record) => record.instance === instance);
    assert.deepEqual(
      own.map((record) => record.id),
      [second.id, first.id],
      "newest requests appear first",
    );
    const approved = JSON.parse(
      (
        await cli([
          "approve-request",
          second.id,
          "--public-key-file",
          publicPath,
          "--days",
          "365",
          "--requests-per-minute",
          "3",
          "--devices-per-minute",
          "9",
        ])
      ).stdout,
    );
    tokenIds.push(approved.tokenId);
    assert.equal(
      await access.getToken(winner.tokenId!),
      null,
      "renewal revokes the previous instance grant atomically",
    );
    await assert.rejects(auth.authenticate(firstClaim.data.credential.token));
    const endpoint = `/api/v1/registrations/${second.id}`;
    const claim = await api(endpoint + "/claim", "POST");
    assert.equal((await auth.authenticate(claim.data.credential.token)).requestsPerMinute, 3);
    assert.equal((await api(endpoint + "/claim", "POST")).data.credential.token, claim.data.credential.token);
    await api(endpoint + "/ack", "POST", { tokenId: approved.tokenId });
    assert.equal((await api(endpoint + "/claim", "POST")).status, 409);
    await assert.rejects(cli(["approve-request", second.id, "--public-key-file", publicPath]));
    const third = await makeRequest();
    await cli(["deny-request", third.id, "--reason", "Contact the operator."]);
    assert.equal(
      (await api(`/api/v1/registrations/${third.id}`, "GET")).data.registration.reason,
      "Contact the operator.",
    );
    assert.equal(
      (await access.getToken(approved.tokenId))?.devicesPerMinute,
      9,
      "denied renewal leaves the active grant intact",
    );
    assert.ok(
      !JSON.stringify(await store.list()).includes(claim.data.credential.token),
      "Redis enrollment records do not store JWTs",
    );
  } finally {
    if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
    if (redis.isReady) {
      const keys = [
        ...records.map((record) => `push:registration:${record.id}`),
        `push:enrollment:${createHash("sha256")
          .update(instance + "\n" + fingerprint)
          .digest("hex")}`,
        `push:instance-grant:${instance}`,
        ...tokenIds.map((id) => `push:token:${id}`),
        ...(await redis.keys(`push:nonce:registration:${fingerprint}:*`)),
      ];
      await redis.del(keys);
    }
    if (redis.isOpen) await redis.quit();
    await rm(directory, { recursive: true, force: true });
  }
});
