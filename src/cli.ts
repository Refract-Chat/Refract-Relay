import "dotenv/config";
import { parseArgs } from "node:util";
import { readFileSync, writeFileSync } from "node:fs";
import { createHash, createPrivateKey, randomBytes, randomUUID } from "node:crypto";
import { createClient } from "redis";
import { decodeJwt } from "jose";
import { encryptPushPayload, isValidPushKey } from "@refract-chat/sdk";
import { createAccessStore, type AccessStore } from "./accessStore.js";
import { instanceDomain, RelayAuth } from "./auth.js";
import { signedPushHeaders } from "./client.js";
import { readApplicationIds, readConfig } from "./config.js";
import { backendPublicKey, publicKeyBase64 } from "./keys.js";
import { validatePushRequest } from "./validation.js";
import { discoverBackendKey } from "./discovery.js";
import { createRegistrationStore } from "./registrationStore.js";
import { RelayRegistrations } from "./registrations.js";

const HELP = `Usage:
  yarn issue_token INSTANCE_FQDN [--public-key-file PATH] [--days 30] [--requests-per-minute 60] [--devices-per-minute 600] [--out PATH]
  yarn revoke_token TOKEN_ID
  yarn list_tokens
  yarn list_requests [--limit 200]
  yarn approve_request REQUEST_ID [--days 180] [--requests-per-minute 60] [--devices-per-minute 600] [--public-key-file PATH]
  yarn deny_request REQUEST_ID [--reason TEXT]
  yarn test:push --client-file PATH --private-key-file PATH --device-file PATH [--url http://127.0.0.1:8780] [--dry-run]

issue_token pins the backend's Ed25519 key from HTTPS discovery or --public-key-file for local/offline instances.
--out writes private client credentials. list_tokens shows each grant's use and the addresses it came from.
test:push sends one push to the device JSON's target ({ deviceId, platform, applicationId, token }).
With --key (the device's encryption key) it is a readable test notification; without it, an opaque
payload the device cannot open, which proves provider delivery only (iOS shows a placeholder, Android nothing).
list_requests shows newest first. approve_request verifies the requested key through HTTPS discovery.
Approval replaces any earlier registration grant for the instance. Credentials are claimed by the backend, never printed.
Readable test pushes take --user-id ID and --instance-url URL (default https://INSTANCE).
The backend private key is used only by the test client, and is never stored in relay Redis.
`;

function number(value: string | undefined, fallback: number, max: number): number {
  const parsed = value === undefined ? fallback : Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > max)
    throw new Error("Token lifetimes and quotas must be positive whole numbers within the documented limits.");
  return parsed;
}

/** Active grants, and revoked ones whose usage is kept until their original expiry. JWTs are never stored. */
async function listTokens(store: AccessStore) {
  const tokens = await Promise.all(
    (await store.listTokenIds()).map(async (tokenId) => {
      const [grant, usage] = await Promise.all([store.getToken(tokenId), store.getUsage(tokenId)]);
      return {
        tokenId,
        instance: grant?.instance ?? usage?.instance,
        status: grant ? "active" : "revoked",
        ...(grant && {
          expiresAt: new Date(grant.expiresAt * 1000).toISOString(),
          requestsPerMinute: grant.requestsPerMinute,
          devicesPerMinute: grant.devicesPerMinute,
        }),
        usage,
      };
    }),
  );
  return tokens.sort((a, b) => String(a.instance).localeCompare(String(b.instance)));
}

async function main() {
  const { positionals, values } = parseArgs({
    allowPositionals: true,
    options: {
      "public-key-file": { type: "string" },
      days: { type: "string" },
      "requests-per-minute": { type: "string" },
      "devices-per-minute": { type: "string" },
      out: { type: "string" },
      "client-file": { type: "string" },
      "private-key-file": { type: "string" },
      "device-file": { type: "string" },
      url: { type: "string" },
      key: { type: "string" },
      "instance-url": { type: "string" },
      "user-id": { type: "string" },
      "dry-run": { type: "boolean" },
      help: { type: "boolean" },
      reason: { type: "string" },
      limit: { type: "string" },
    },
  });
  if (values.help || !positionals.length) {
    console.log(HELP);
    return;
  }
  const [command, identifier] = positionals;
  if (command === "test-push") {
    if (!values["client-file"] || !values["private-key-file"] || !values["device-file"]) throw new Error(HELP);
    const client = JSON.parse(readFileSync(values["client-file"], "utf8")) as {
      token: string;
      instance: string;
      issuer: string;
    };
    const claims = decodeJwt(client.token);
    if (claims.sub !== client.instance || claims.iss !== client.issuer || claims.aud !== client.issuer)
      throw new Error("The client credential metadata does not match its JWT.");
    if (typeof claims.exp !== "number" || claims.exp <= Math.floor(Date.now() / 1000))
      throw new Error("The client token has expired.");
    const privateKey = createPrivateKey(readFileSync(values["private-key-file"]));
    if (createHash("sha256").update(publicKeyBase64(privateKey)).digest("hex") !== claims.keyHash) {
      throw new Error("The backend private key does not match the key pinned to this JWT.");
    }
    const device = JSON.parse(readFileSync(values["device-file"], "utf8"));
    if (!device.deviceId) device.deviceId = randomUUID().replaceAll("-", "");
    if (values.key !== undefined && !isValidPushKey(values.key))
      throw new Error("--key must be the device's 32-byte base64url encryption key.");
    const payload = values.key
      ? encryptPushPayload(values.key, {
          v: 1,
          type: "test",
          instanceUrl: values["instance-url"] ?? `https://${client.instance}`,
          userId: number(values["user-id"], 1, Number.MAX_SAFE_INTEGER),
          title: "Refract.Chat test",
          body: "Push notifications are working.",
          sentAt: Date.now(),
        })
      : randomBytes(96).toString("base64url");
    const push = validatePushRequest({ pushes: [{ ...device, payload }] }, readApplicationIds(), client.instance);
    const body = JSON.stringify(push);
    const url = new URL("/api/v1/push", values.url ?? "http://127.0.0.1:8780");
    if (!["http:", "https:"].includes(url.protocol)) throw new Error("Use an HTTP(S) relay URL.");
    const headers = signedPushHeaders({
      token: client.token,
      instance: client.instance,
      audience: client.issuer,
      privateKey,
      method: "POST",
      path: url.pathname,
      body,
    });
    if (values["dry-run"]) {
      console.log("Test payload validated and signed. No notification was sent.");
      return;
    }
    const response = await fetch(url, {
      method: "POST",
      headers,
      body,
      redirect: "error",
      signal: AbortSignal.timeout(120000),
    });
    const result = (await response.json()) as { success?: boolean; receipt?: { failedCount: number } };
    console.log(JSON.stringify(result, null, 2));
    if (!response.ok || !result.success || result.receipt?.failedCount) process.exitCode = 1;
    return;
  }
  if (
    !(["list-tokens", "list-requests"].includes(command)
      ? !identifier
      : identifier && ["issue-token", "revoke-token", "approve-request", "deny-request"].includes(command)) ||
    positionals.length > 2
  )
    throw new Error(HELP);
  const config = readConfig();
  const publicKey =
    command === "issue-token"
      ? values["public-key-file"]
        ? readFileSync(values["public-key-file"], "utf8")
        : await discoverBackendKey(instanceDomain(identifier))
      : "";
  const redis = createClient({
    RESP: 2,
    url: config.redisUrl,
    socket: { connectTimeout: 5000, reconnectStrategy: false },
  });
  redis.on("error", () => {});
  try {
    await redis.connect();
    const store = createAccessStore(redis);
    const auth = new RelayAuth(config, store);
    const registrations = new RelayRegistrations(config, createRegistrationStore(redis), store, auth);
    if (command === "list-requests") {
      console.log(JSON.stringify((await registrations.list()).slice(0, number(values.limit, 200, 10000)), null, 2));
      return;
    }
    if (command === "approve-request" || command === "deny-request") {
      const record = await createRegistrationStore(redis).get(identifier);
      if (!record || record.status !== "pending")
        throw new Error("The registration is missing or has already been decided.");
      const approved = command === "approve-request";
      const key = approved
        ? values["public-key-file"]
          ? readFileSync(values["public-key-file"], "utf8")
          : await discoverBackendKey(record.instance)
        : undefined;
      console.log(
        JSON.stringify(
          await registrations.decide(
            identifier,
            approved,
            key,
            {
              days: number(values.days, 180, 365),
              requestsPerMinute: number(values["requests-per-minute"], config.requestsPerMinute, 100000),
              devicesPerMinute: number(values["devices-per-minute"], config.devicesPerMinute, 100000),
            },
            values.reason ?? null,
          ),
          null,
          2,
        ),
      );
      return;
    }
    if (command === "list-tokens") {
      console.log(JSON.stringify(await listTokens(store), null, 2));
      return;
    }
    if (command === "revoke-token") {
      await auth.revoke(identifier);
      console.log("Token revoked.");
      return;
    }
    const issued = await auth.issue(identifier, publicKey, {
      days: number(values.days, config.tokenDays, 365),
      requestsPerMinute: number(values["requests-per-minute"], config.requestsPerMinute, 100000),
      devicesPerMinute: number(values["devices-per-minute"], config.devicesPerMinute, 100000),
    });
    const credential = {
      token: issued.token,
      tokenId: issued.record.id,
      instance: issued.record.instance,
      issuer: config.issuer,
      expiresAt: new Date(issued.record.expiresAt * 1000).toISOString(),
      requestsPerMinute: issued.record.requestsPerMinute,
      devicesPerMinute: issued.record.devicesPerMinute,
    };
    if (values.out) {
      try {
        writeFileSync(values.out, JSON.stringify(credential, null, 2) + "\n", { flag: "wx", mode: 0o600 });
      } catch (error) {
        await auth.revoke(issued.record.id);
        throw error;
      }
      console.log(
        `Issued token ${credential.tokenId} for ${credential.instance}; saved client credentials to ${values.out}.`,
      );
    } else {
      console.log(JSON.stringify(credential, null, 2));
    }
  } finally {
    if (redis.isOpen) await redis.quit();
  }
}

// The compiled CLI runs under ordinary Node in the production image; no tsx/dev dependencies are needed.
void main().catch((error: unknown) => {
  // Provider/network failures can contain credentials. Only known local validation messages are printed.
  const message =
    error instanceof Error && !(error as NodeJS.ErrnoException).code && error.name === "Error"
      ? error.message
      : "Check command arguments, credential/key files and Redis. Use --help for usage.";
  console.error(message);
  process.exitCode = 1;
});
