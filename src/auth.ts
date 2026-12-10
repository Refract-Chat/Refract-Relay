import { createHash, randomUUID, verify } from "node:crypto";
import { SignJWT, jwtVerify } from "jose";
import { PUSH_RELAY_HEADERS, isInstanceDomain, pushRelaySigningString } from "@refract-chat/sdk";
import type { RelayConfig } from "./config.js";
import { backendPublicKey, publicKeyBase64 } from "./keys.js";
import type { AccessStore, ClientToken, UsageEvent } from "./accessStore.js";

const CLOCK_SKEW_SECONDS = 300;
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;

export class AccessError extends Error {
  constructor(
    public code: string,
    public status = 401,
    public retryAfter?: number,
  ) {
    super(code);
  }
}

export function instanceDomain(value: string): string {
  const instance = value.trim().toLowerCase();
  if (!isInstanceDomain(instance) || new URL(`https://${instance}`).host !== instance) {
    throw new Error("Supply the backend's instance FQDN, optionally including its development port.");
  }
  return instance;
}

/** Issue expiring, revocable JWTs bound to a pinned backend public key and a separate quota per token. */
export class RelayAuth {
  private signingKey: Uint8Array;
  constructor(
    private config: RelayConfig,
    private store: AccessStore,
  ) {
    // This secret stays on the relay. Backend clients prove their identity with their own Ed25519 key.
    this.signingKey = new TextEncoder().encode(config.jwtSecret);
  }

  createGrant(
    instance: string,
    publicKey: string,
    options: Partial<Pick<ClientToken, "requestsPerMinute" | "devicesPerMinute">> & { days?: number } = {},
  ) {
    for (const [value, maximum] of [
      [options.days ?? this.config.tokenDays, 365],
      [options.requestsPerMinute ?? this.config.requestsPerMinute, 100000],
      [options.devicesPerMinute ?? this.config.devicesPerMinute, 100000],
    ]) {
      if (!Number.isSafeInteger(value) || value < 1 || value > maximum)
        throw new Error("Use positive whole-number token lifetimes and quotas within the configured limits.");
    }
    const issuedAt = Math.floor(Date.now() / 1000);
    const record: ClientToken = {
      id: randomUUID(),
      instance: instanceDomain(instance),
      publicKey: publicKeyBase64(backendPublicKey(publicKey)),
      issuedAt,
      expiresAt: issuedAt + (options.days ?? this.config.tokenDays) * 86400,
      requestsPerMinute: options.requestsPerMinute ?? this.config.requestsPerMinute,
      devicesPerMinute: options.devicesPerMinute ?? this.config.devicesPerMinute,
    };
    return record;
  }

  /** Reconstruct the same JWT during delivery retries; Redis stores only the grant. */
  async encodeGrant(record: ClientToken): Promise<string> {
    return new SignJWT({ keyHash: createHash("sha256").update(record.publicKey).digest("hex") })
      .setProtectedHeader({ alg: "HS256", typ: "JWT" })
      .setIssuer(this.config.issuer)
      .setAudience(this.config.issuer)
      .setSubject(record.instance)
      .setJti(record.id)
      .setIssuedAt(record.issuedAt)
      .setExpirationTime(record.expiresAt)
      .sign(this.signingKey);
  }

  async issue(...args: Parameters<RelayAuth["createGrant"]>) {
    const record = this.createGrant(...args);
    const token = await this.encodeGrant(record);
    await this.store.saveToken(record);
    return { token, record };
  }

  async authenticate(token: string): Promise<ClientToken> {
    let payload;
    try {
      ({ payload } = await jwtVerify(token, this.signingKey, {
        algorithms: ["HS256"],
        issuer: this.config.issuer,
        audience: this.config.issuer,
        requiredClaims: ["sub", "jti", "iat", "exp", "keyHash"],
        typ: "JWT",
      }));
    } catch {
      throw new AccessError("invalid_token");
    }
    if (typeof payload.jti !== "string" || !uuid.test(payload.jti)) throw new AccessError("invalid_token");
    const record = await this.store.getToken(payload.jti);
    if (
      !record ||
      record.instance !== payload.sub ||
      record.expiresAt !== payload.exp ||
      record.issuedAt !== payload.iat ||
      record.expiresAt <= Math.floor(Date.now() / 1000) ||
      createHash("sha256").update(record.publicKey).digest("hex") !== payload.keyHash
    )
      throw new AccessError("invalid_token");
    return record;
  }

  async verifyRequest(
    record: ClientToken,
    token: string,
    request: {
      method: string;
      path: string;
      body: Buffer;
      headers: Record<string, string | string[] | undefined>;
    },
  ): Promise<void> {
    const instance = request.headers[PUSH_RELAY_HEADERS.instance];
    const timestamp = request.headers[PUSH_RELAY_HEADERS.timestamp];
    const nonce = request.headers[PUSH_RELAY_HEADERS.nonce];
    const signature = request.headers[PUSH_RELAY_HEADERS.signature];
    if (
      instance !== record.instance ||
      typeof timestamp !== "string" ||
      !/^\d{10}$/.test(timestamp) ||
      Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp)) > CLOCK_SKEW_SECONDS ||
      typeof nonce !== "string" ||
      !/^[A-Za-z0-9_-]{16,64}$/.test(nonce) ||
      typeof signature !== "string" ||
      !/^[A-Za-z0-9+/]{86}==$/.test(signature)
    )
      throw new AccessError("invalid_signature");
    const signed = pushRelaySigningString({
      method: request.method,
      path: request.path,
      instance: record.instance,
      audience: this.config.issuer,
      token,
      timestamp,
      nonce,
      bodyHash: createHash("sha256").update(request.body).digest("hex"),
    });
    if (!verify(null, Buffer.from(signed), backendPublicKey(record.publicKey), Buffer.from(signature, "base64"))) {
      throw new AccessError("invalid_signature");
    }
    if (!(await this.store.consumeNonce(record.id, nonce, 2 * CLOCK_SKEW_SECONDS + 1)))
      throw new AccessError("replayed_request");
    const rate = await this.store.consumeRate(record.id, "requests", 1, record.requestsPerMinute);
    if (!rate.allowed) throw new AccessError("rate_limited", 429, rate.retryAfter);
  }

  async chargeDevices(record: ClientToken, count: number): Promise<void> {
    const rate = await this.store.consumeRate(record.id, "devices", count, record.devicesPerMinute);
    if (!rate.allowed) throw new AccessError("rate_limited", 429, rate.retryAfter);
  }

  /** Record which address presented this token and what came of it, for `yarn list_tokens`. */
  async recordUsage(record: ClientToken, event: UsageEvent): Promise<void> {
    await this.store.recordUsage(record, event);
  }

  async revoke(id: string): Promise<void> {
    if (!uuid.test(id)) throw new Error("Supply a token UUID.");
    await this.store.revokeToken(id);
  }
}
