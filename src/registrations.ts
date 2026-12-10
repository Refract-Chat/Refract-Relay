import { createHash, verify } from "node:crypto";
import {
  PUSH_RELAY_HEADERS,
  pushRelayRegistrationSigningString,
  type IPushRelayCredential,
  type IPushRelayRegistrationRequest,
} from "@refract-chat/sdk";
import { AccessError, instanceDomain, type RelayAuth } from "./auth.js";
import type { AccessStore, ClientToken } from "./accessStore.js";
import type { RelayConfig } from "./config.js";
import { backendPublicKey, publicKeyBase64 } from "./keys.js";
import { InputError } from "./validation.js";
import type { RegistrationRecord, RegistrationStore } from "./registrationStore.js";

const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
export const keyFingerprint = (key: string) => createHash("sha256").update(key).digest("hex");
export const registrationView = ({ publicKey: _key, requestedFrom: _ip, ...view }: RegistrationRecord) => view;
export function credentialView(record: ClientToken, token: string, issuer: string): IPushRelayCredential {
  return {
    token,
    tokenId: record.id,
    instance: record.instance,
    issuer,
    expiresAt: new Date(record.expiresAt * 1000).toISOString(),
    requestsPerMinute: record.requestsPerMinute,
    devicesPerMinute: record.devicesPerMinute,
  };
}

type SignedRequest = {
  method: string;
  path: string;
  body: Buffer;
  headers: Record<string, string | string[] | undefined>;
};

/** Bootstrap requests prove possession of the submitted key; only an operator can authorize delivery. */
export class RelayRegistrations {
  constructor(
    private config: RelayConfig,
    private store: RegistrationStore,
    private access: AccessStore,
    private auth: RelayAuth,
  ) {}

  async limit(ip: string, submitting: boolean) {
    for (const [id, max] of [
      [`registration-ip:${keyFingerprint(ip)}`, 60],
      ...(submitting
        ? [
            ["registration-global", 30],
            [`registration-submit:${keyFingerprint(ip)}`, 5],
          ]
        : []),
    ] as [string, number][]) {
      const rate = await this.access.consumeRate(id, "requests", 1, max);
      if (!rate.allowed) throw new AccessError("rate_limited", 429, rate.retryAfter);
    }
  }

  private async verify(instance: string, publicKey: string, request: SignedRequest) {
    const timestamp = request.headers[PUSH_RELAY_HEADERS.timestamp];
    const nonce = request.headers[PUSH_RELAY_HEADERS.nonce];
    const signature = request.headers[PUSH_RELAY_HEADERS.signature];
    if (
      request.headers[PUSH_RELAY_HEADERS.instance] !== instance ||
      typeof timestamp !== "string" ||
      !/^\d{10}$/.test(timestamp) ||
      Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp)) > 300 ||
      typeof nonce !== "string" ||
      !/^[A-Za-z0-9_-]{16,64}$/.test(nonce) ||
      typeof signature !== "string" ||
      !/^[A-Za-z0-9+/]{86}==$/.test(signature)
    )
      throw new AccessError("invalid_signature");
    const signed = pushRelayRegistrationSigningString({
      method: request.method,
      path: request.path,
      instance,
      audience: this.config.issuer,
      timestamp,
      nonce,
      bodyHash: createHash("sha256").update(request.body).digest("hex"),
    });
    if (!verify(null, Buffer.from(signed), backendPublicKey(publicKey), Buffer.from(signature, "base64")))
      throw new AccessError("invalid_signature");
    if (!(await this.access.consumeNonce(`registration:${keyFingerprint(publicKey)}`, nonce, 601)))
      throw new AccessError("replayed_request");
  }

  async submit(input: unknown, request: SignedRequest, ip: string) {
    let body: IPushRelayRegistrationRequest;
    try {
      const value = input as IPushRelayRegistrationRequest;
      if (
        !value ||
        !uuid.test(value.id) ||
        typeof value.instance !== "string" ||
        typeof value.publicKey !== "string" ||
        value.publicKey.length > 1024 ||
        Object.keys(value).some((key) => !["id", "instance", "publicKey"].includes(key))
      )
        throw new Error();
      body = {
        id: value.id,
        instance: instanceDomain(value.instance),
        publicKey: publicKeyBase64(backendPublicKey(value.publicKey)),
      };
    } catch {
      throw new InputError("Supply a request UUID, instance domain and Ed25519 public key.");
    }
    await this.verify(body.instance, body.publicKey, request);
    const fingerprint = keyFingerprint(body.publicKey);
    const sameId = await this.store.get(body.id);
    if (sameId) {
      if (sameId.instance !== body.instance || sameId.publicKey !== body.publicKey)
        throw new AccessError("registration_conflict", 409);
      return this.status(sameId);
    }
    const previous = await this.store.latest(body.instance, fingerprint);
    if (previous && ["pending", "approved"].includes((await this.status(previous)).status))
      return this.status(previous);
    const record: RegistrationRecord = {
      ...body,
      keyFingerprint: fingerprint,
      requestedFrom: ip,
      status: "pending",
      createdAt: new Date().toISOString(),
      decidedAt: null,
      reason: null,
      tokenId: null,
      expiresAt: null,
      requestsPerMinute: null,
      devicesPerMinute: null,
    };
    if (!(await this.store.create(record, previous?.id ?? null))) throw new AccessError("registration_conflict", 409);
    return record;
  }

  private async status(record: RegistrationRecord): Promise<RegistrationRecord> {
    if (!record.tokenId) return record;
    if (Date.parse(record.expiresAt!) <= Date.now()) return { ...record, status: "expired" };
    if (!(await this.access.getToken(record.tokenId))) return { ...record, status: "revoked" };
    return record;
  }

  async read(id: string, request: SignedRequest) {
    if (!uuid.test(id)) throw new InputError("Supply a registration UUID.");
    const record = await this.store.get(id);
    if (!record) throw new AccessError("registration_not_found", 404);
    await this.verify(record.instance, record.publicKey, request);
    return this.status(record);
  }

  async claim(id: string, request: SignedRequest) {
    const record = await this.read(id, request);
    if (record.status !== "approved") throw new AccessError("credential_unavailable", 409);
    const grant = await this.access.getToken(record.tokenId!);
    if (!grant) throw new AccessError("credential_unavailable", 409);
    return {
      registration: registrationView(record),
      credential: credentialView(grant, await this.auth.encodeGrant(grant), this.config.issuer),
    };
  }

  async acknowledge(id: string, request: SignedRequest) {
    const record = await this.read(id, request);
    if (record.status === "active") return record;
    if (record.status !== "approved") throw new AccessError("credential_unavailable", 409);
    let body;
    try {
      body = JSON.parse(request.body.toString("utf8"));
    } catch {
      throw new InputError("Send the saved token id.");
    }
    if (!body || typeof body !== "object" || body.tokenId !== record.tokenId)
      throw new InputError("The saved token id does not match this approval.");
    const next: RegistrationRecord = { ...record, status: "active" };
    if (!(await this.store.update(record, next))) throw new AccessError("registration_conflict", 409);
    return next;
  }

  async decide(
    id: string,
    approved: boolean,
    publicKey?: string,
    options: Parameters<RelayAuth["createGrant"]>[2] = {},
    reason: string | null = null,
  ) {
    if (!uuid.test(id)) throw new Error("Supply a registration UUID.");
    const record = await this.store.get(id);
    if (!record || record.status !== "pending")
      throw new Error("The registration is missing or has already been decided.");
    if (reason && (reason.length > 500 || /[\x00-\x1f]/.test(reason)))
      throw new Error("Use a reason of at most 500 characters without control characters.");
    if (approved && (!publicKey || publicKeyBase64(backendPublicKey(publicKey)) !== record.publicKey))
      throw new Error("The discovered backend public key does not match this request. Approval refused.");
    const grant = approved ? this.auth.createGrant(record.instance, record.publicKey, options) : undefined;
    const next: RegistrationRecord = {
      ...record,
      status: approved ? "approved" : "denied",
      decidedAt: new Date().toISOString(),
      reason,
      ...(grant && {
        tokenId: grant.id,
        expiresAt: new Date(grant.expiresAt * 1000).toISOString(),
        requestsPerMinute: grant.requestsPerMinute,
        devicesPerMinute: grant.devicesPerMinute,
      }),
    };
    if (!(await this.store.update(record, next, grant)))
      throw new Error("The registration changed during review. List requests and try again.");
    return next;
  }

  async list() {
    return Promise.all((await this.store.list()).map((record) => this.status(record)));
  }
}
