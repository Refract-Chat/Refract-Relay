import { createPrivateKey, randomUUID, sign, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { connect, type ClientHttp2Session } from "node:http2";
import { resolve } from "node:path";
import type { ApnsEnvironment, IPushRelayPush } from "@refract-chat/sdk";
import { ConfigurationError, type RelayConfig } from "../config.js";
import { log, tokenFingerprint } from "../log.js";
import { apnsPayload, PUSH_TTL_SECONDS } from "../payload.js";
import type { DeliveryProvider, DeliveryResult } from "./provider.js";

/** Apple's provider JWT uses an ES256 signature encoded as raw R/S bytes, rather than ASN.1 DER. */
export function apnsAuthorizationToken(key: KeyObject, keyId: string, teamId: string, now = Date.now()): string {
  const header = Buffer.from(JSON.stringify({ alg: "ES256", kid: keyId })).toString("base64url");
  const claims = Buffer.from(JSON.stringify({ iss: teamId, iat: Math.floor(now / 1000) })).toString("base64url");
  const unsigned = `${header}.${claims}`;
  const signature = sign("sha256", Buffer.from(unsigned), { key, dsaEncoding: "ieee-p1363" }).toString("base64url");
  return `${unsigned}.${signature}`;
}

export class ApnsProvider implements DeliveryProvider {
  private key: KeyObject;
  private sessions = new Map<ApnsEnvironment, ClientHttp2Session>();
  private authorization: { value: string; expiresAt: number } | null = null;

  constructor(
    private config: NonNullable<RelayConfig["apns"]>,
    private openSession = (environment: ApnsEnvironment) =>
      connect(environment === "sandbox" ? "https://api.sandbox.push.apple.com" : "https://api.push.apple.com"),
  ) {
    const path = resolve(config.keyFile);
    try {
      this.key = createPrivateKey(readFileSync(path));
    } catch {
      throw new ConfigurationError(`APNS_KEY_FILE: ${path} is missing or is not a private key.`);
    }
    if (this.key.asymmetricKeyType !== "ec" || this.key.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
      throw new ConfigurationError("APNS_KEY_FILE must contain an APNs P-256 signing key.");
    }
    log.info("apns_configured", { keyFile: path, keyId: config.keyId, teamId: config.teamId });
  }

  private getAuthorization(): string {
    // Apple accepts tokens for one hour. Reuse ours and refresh before expiry instead of signing every push.
    if (!this.authorization || Date.now() >= this.authorization.expiresAt) {
      this.authorization = {
        value: apnsAuthorizationToken(this.key, this.config.keyId, this.config.teamId),
        expiresAt: Date.now() + 50 * 60 * 1000,
      };
    }
    return this.authorization.value;
  }

  private getSession(environment: ApnsEnvironment): ClientHttp2Session {
    // Keep one HTTP/2 connection for each environment; a closed/GOAWAY connection is recreated on the next send.
    const existing = this.sessions.get(environment);
    if (existing && !existing.closed && !existing.destroyed) return existing;
    const session = this.openSession(environment);
    this.sessions.set(environment, session);
    const forget = () => {
      if (this.sessions.get(environment) === session) this.sessions.delete(environment);
    };
    session.on("error", () => {
      forget();
      session.destroy();
    });
    session.on("goaway", () => {
      forget();
      session.close();
    });
    session.on("close", forget);
    return session;
  }

  async send(target: IPushRelayPush, instance: string): Promise<DeliveryResult> {
    const environment = target.apnsEnvironment ?? this.config.environment;
    // Apple's reason is already a bounded code; the token itself stays out of the log.
    const failed = (result: DeliveryResult, httpStatus?: number) =>
      log.warn("apns_send_failed", {
        deviceId: target.deviceId,
        applicationId: target.applicationId,
        tokenHash: tokenFingerprint(target.token),
        environment,
        httpStatus: httpStatus || undefined,
        code: result.error?.code,
      });
    const unavailable: DeliveryResult = {
      status: "failed",
      error: { code: "apns_unavailable", retryable: true, tokenInvalid: false },
    };
    try {
      const session = this.getSession(environment);
      const requestedId = randomUUID();
      const request = session.request({
        ":method": "POST",
        ":path": `/3/device/${target.token}`,
        authorization: `bearer ${this.getAuthorization()}`,
        "apns-topic": target.applicationId,
        "apns-id": requestedId,
        "apns-push-type": "alert",
        "apns-priority": "10",
        "apns-expiration": String(Math.floor(Date.now() / 1000) + PUSH_TTL_SECONDS),
        "content-type": "application/json",
      });
      return await new Promise<DeliveryResult>((resolve) => {
        let status = 0;
        let providerId: string = requestedId;
        let body = "";
        let finished = false;
        const finish = (result: DeliveryResult) => {
          if (finished) return;
          finished = true;
          clearTimeout(timer);
          if (result.status === "failed") failed(result, status);
          resolve(result);
        };
        const timer = setTimeout(() => {
          finish({ status: "failed", error: { code: "apns_timeout", retryable: true, tokenInvalid: false } });
          request.destroy();
        }, 10000);
        request.setEncoding("utf8");
        request.on("response", (headers) => {
          status = Number(headers[":status"]);
          if (typeof headers["apns-id"] === "string") providerId = headers["apns-id"];
        });
        request.on("data", (chunk: string) => {
          body += chunk;
          if (body.length > 4096) {
            finish(unavailable);
            request.destroy();
          }
        });
        request.on("error", () => finish(unavailable));
        request.on("close", () => finish(unavailable));
        request.on("end", () => {
          if (status === 200) return finish({ status: "accepted", providerId });
          let reason = "apns_error";
          try {
            const reported = JSON.parse(body).reason;
            if (typeof reported === "string" && /^[A-Za-z0-9_-]{1,80}$/.test(reported)) reason = reported;
          } catch {
            /* A transport or proxy may not return Apple's JSON. */
          }
          finish({
            status: "failed",
            error: {
              code: reason,
              retryable: status === 429 || status >= 500,
              tokenInvalid: status === 410 && reason === "Unregistered",
            },
          });
        });
        request.end(apnsPayload(target, instance));
      });
    } catch {
      failed(unavailable);
      return unavailable;
    }
  }

  close(): void {
    for (const session of this.sessions.values()) session.destroy();
    this.sessions.clear();
  }
}
