import type { ApnsEnvironment } from "@refract-chat/sdk";
import { trustedProxyList } from "./clientIp.js";
import { LOG_LEVELS, defaultLogLevel, type LogLevel } from "./log.js";

export interface RelayConfig {
  host: string;
  port: number;
  redisUrl: string;
  issuer: string;
  jwtSecret: string;
  tokenDays: number;
  requestsPerMinute: number;
  devicesPerMinute: number;
  receiptTtlSeconds: number;
  allowedApplicationIds: string[];
  /** The backend's TRUST_PROXY, TRUST_PROXY_IPS and TRUST_PROXY_HEADER, with the same defaults and meaning. */
  trustProxy: { enabled: boolean; ips: string[]; header: string };
  logLevel: LogLevel;
  fcmEnabled: boolean;
  fcmCredentialsFile?: string;
  fcmProjectId?: string;
  apns?: { keyFile: string; keyId: string; teamId: string; environment: ApnsEnvironment };
}

export class ConfigurationError extends Error {}

function integer(value: string | undefined, fallback: number, max: number, name: string): number {
  const number = value === undefined ? fallback : Number(value);
  if (!Number.isSafeInteger(number) || number < 1 || number > max) throw new ConfigurationError(`Invalid ${name}.`);
  return number;
}

/** The test client needs the app allowlist, but never the relay's private JWT signing secret. */
export function readApplicationIds(env: NodeJS.ProcessEnv = process.env): string[] {
  const allowedApplicationIds = (env.PUSH_ALLOWED_APPLICATION_IDS ?? "chat.refract.app,chat.refract.app.dev")
    .split(",")
    .map((id) => id.trim())
    .filter(Boolean);
  if (
    !allowedApplicationIds.length ||
    allowedApplicationIds.some((id) => id.length > 255 || !/^[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)+$/.test(id))
  ) {
    throw new ConfigurationError("Set PUSH_ALLOWED_APPLICATION_IDS to the allowed package/bundle identifiers.");
  }
  return allowedApplicationIds;
}

/** Validate startup settings without exposing their values in configuration error messages. */
export function readConfig(env: NodeJS.ProcessEnv = process.env): RelayConfig {
  // No default: issued JWTs and request signatures are bound to this origin, so every relay names its own.
  const issuer = env.RELAY_ISSUER ?? "";
  try {
    const url = new URL(issuer);
    if (!["http:", "https:"].includes(url.protocol) || url.origin !== issuer) throw new Error();
  } catch {
    throw new ConfigurationError("Set RELAY_ISSUER to the relay's public URL origin, e.g. https://relay.example.org.");
  }
  const jwtSecret = env.JWT_SECRET;
  if (!jwtSecret || jwtSecret.length < 32) {
    throw new ConfigurationError("Set JWT_SECRET to a random signing secret of at least 32 characters.");
  }
  const allowedApplicationIds = readApplicationIds(env);
  const redisUrl = env.REDIS_URL ?? "redis://127.0.0.1:6670/0";
  try {
    if (!["redis:", "rediss:"].includes(new URL(redisUrl).protocol)) throw new Error();
  } catch {
    throw new ConfigurationError("REDIS_URL must be a redis:// or rediss:// URL.");
  }
  const trustProxy = env.TRUST_PROXY || "false";
  if (trustProxy !== "true" && trustProxy !== "false")
    throw new ConfigurationError("TRUST_PROXY must be true or false.");
  const proxyIps = (env.TRUST_PROXY_IPS || "127.0.0.1,::1")
    .split(",")
    .map((ip) => ip.trim())
    .filter(Boolean);
  if (trustProxy === "true") {
    try {
      trustedProxyList(proxyIps);
    } catch (error) {
      throw new ConfigurationError(
        `TRUST_PROXY_IPS: "${(error as Error).message}" is not an IP address or CIDR range.`,
      );
    }
  }
  const proxyHeader = env.TRUST_PROXY_HEADER || "X-Forwarded-For";
  if (!/^[A-Za-z0-9-]{1,64}$/.test(proxyHeader)) {
    throw new ConfigurationError("TRUST_PROXY_HEADER must be an HTTP header name.");
  }
  const logLevel = env.LOG_LEVEL ?? defaultLogLevel(env);
  if (!LOG_LEVELS.includes(logLevel as LogLevel)) {
    throw new ConfigurationError("LOG_LEVEL must be debug, info, warn or error.");
  }
  // Either provider can be enabled alone; the HTTP/Redis service also supports initial setup with neither.
  const fcmValue = env.FCM_ENABLED ?? (env.GOOGLE_APPLICATION_CREDENTIALS ? "true" : "false");
  if (fcmValue !== "true" && fcmValue !== "false") throw new ConfigurationError("FCM_ENABLED must be true or false.");
  // The key file itself is checked when the FCM provider is created (providers/fcm.ts), before the relay listens.
  if (fcmValue === "true" && !env.GOOGLE_APPLICATION_CREDENTIALS) {
    throw new ConfigurationError(
      "FCM is enabled: set GOOGLE_APPLICATION_CREDENTIALS to the Firebase service-account key file.",
    );
  }
  const apnsValues = [env.APNS_KEY_FILE, env.APNS_KEY_ID, env.APNS_TEAM_ID];
  if (apnsValues.some(Boolean) && !apnsValues.every(Boolean)) {
    throw new ConfigurationError("Set APNS_KEY_FILE, APNS_KEY_ID and APNS_TEAM_ID together.");
  }
  if (
    apnsValues.every(Boolean) &&
    (!/^[A-Za-z0-9]{10}$/.test(env.APNS_KEY_ID!) || !/^[A-Za-z0-9]{10}$/.test(env.APNS_TEAM_ID!))
  ) {
    throw new ConfigurationError("APNS_KEY_ID and APNS_TEAM_ID must be ten-character Apple identifiers.");
  }
  const environment = env.APNS_DEFAULT_ENVIRONMENT ?? "production";
  if (environment !== "production" && environment !== "sandbox") {
    throw new ConfigurationError("APNS_DEFAULT_ENVIRONMENT must be production or sandbox.");
  }
  return {
    host: env.HOST ?? "0.0.0.0",
    port: integer(env.PORT, 8780, 65535, "PORT"),
    redisUrl,
    issuer,
    jwtSecret,
    tokenDays: integer(env.RELAY_TOKEN_DAYS, 30, 365, "RELAY_TOKEN_DAYS"),
    requestsPerMinute: integer(env.RELAY_REQUESTS_PER_MINUTE, 60, 100000, "RELAY_REQUESTS_PER_MINUTE"),
    devicesPerMinute: integer(env.RELAY_DEVICES_PER_MINUTE, 600, 100000, "RELAY_DEVICES_PER_MINUTE"),
    receiptTtlSeconds: integer(env.PUSH_RECEIPT_TTL_SECONDS, 86400, 604800, "PUSH_RECEIPT_TTL_SECONDS"),
    allowedApplicationIds,
    trustProxy: { enabled: trustProxy === "true", ips: proxyIps, header: proxyHeader },
    logLevel: logLevel as LogLevel,
    fcmEnabled: fcmValue === "true",
    fcmCredentialsFile: fcmValue === "true" ? env.GOOGLE_APPLICATION_CREDENTIALS : undefined,
    fcmProjectId: env.FCM_PROJECT_ID || undefined,
    apns: apnsValues.every(Boolean)
      ? {
          keyFile: env.APNS_KEY_FILE!,
          keyId: env.APNS_KEY_ID!,
          teamId: env.APNS_TEAM_ID!,
          environment,
        }
      : undefined,
  };
}

/** The startup log's record of what was validated: settings, paths and ids, never secret values. */
export function describeConfig(config: RelayConfig, env: NodeJS.ProcessEnv = process.env) {
  const redis = new URL(config.redisUrl);
  return {
    nodeEnv: env.NODE_ENV ?? null,
    logLevel: config.logLevel,
    listen: `${config.host}:${config.port}`,
    issuer: config.issuer,
    redis: `${redis.protocol}//${redis.host}${redis.pathname}`,
    jwtSecretLength: config.jwtSecret.length,
    tokenDays: config.tokenDays,
    requestsPerMinute: config.requestsPerMinute,
    devicesPerMinute: config.devicesPerMinute,
    receiptTtlSeconds: config.receiptTtlSeconds,
    allowedApplicationIds: config.allowedApplicationIds,
    trustProxy: config.trustProxy.enabled ? { ips: config.trustProxy.ips, header: config.trustProxy.header } : false,
    fcm: config.fcmEnabled
      ? { credentialsFile: config.fcmCredentialsFile, projectId: config.fcmProjectId ?? null }
      : false,
    apns: config.apns
      ? {
          keyFile: config.apns.keyFile,
          keyId: config.apns.keyId,
          teamId: config.apns.teamId,
          environment: config.apns.environment,
        }
      : false,
  };
}
