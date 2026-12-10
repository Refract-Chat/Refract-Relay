import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { cert, deleteApp, initializeApp } from "firebase-admin/app";
import { getMessaging } from "firebase-admin/messaging";
import { ConfigurationError, type RelayConfig } from "../config.js";
import { isDebugLogging, log, tokenFingerprint } from "../log.js";
import { fcmPayload } from "../payload.js";
import type { DeliveryProvider } from "./provider.js";

const FCM_ERROR_TYPE = "type.googleapis.com/google.firebase.fcm.v1.FcmError";
const BAD_REQUEST_TYPE = "type.googleapis.com/google.rpc.BadRequest";

/** Check the service-account key at startup, so a wrong path or file stops the relay instead of failing each send. */
export function loadServiceAccount(file: string, expectedProjectId?: string) {
  const path = resolve(file);
  const invalid = (problem: string) => new ConfigurationError(`GOOGLE_APPLICATION_CREDENTIALS: ${path} ${problem}`);
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    throw invalid((error as NodeJS.ErrnoException).code === "ENOENT" ? "does not exist." : "cannot be read.");
  }
  let key: Record<string, unknown>;
  try {
    key = JSON.parse(text);
  } catch {
    // JSON.parse quotes the file's text in its message, and this file holds a private key.
    throw invalid("is not valid JSON.");
  }
  if (key === null || typeof key !== "object" || Array.isArray(key)) throw invalid("is not a service-account key.");
  if ("project_info" in key || "client" in key) {
    throw invalid(
      "is the mobile app's google-services.json. Use a Firebase Admin service-account key (Project settings → Service accounts).",
    );
  }
  if (key.type !== "service_account")
    throw invalid('is not a service-account key (expected "type": "service_account").');
  for (const field of ["project_id", "client_email", "private_key"]) {
    if (typeof key[field] !== "string" || !key[field]) throw invalid(`is missing "${field}".`);
  }
  const projectId = key.project_id as string;
  if (expectedProjectId && expectedProjectId !== projectId) {
    throw new ConfigurationError(
      `FCM_PROJECT_ID (${expectedProjectId}) does not match the key's project (${projectId}).`,
    );
  }
  try {
    // cert() also parses the private key now, rather than at the first access-token request.
    const credential = cert({
      projectId,
      clientEmail: key.client_email as string,
      privateKey: key.private_key as string,
    });
    return { credential, path, projectId, clientEmail: key.client_email as string };
  } catch {
    throw invalid('has an unreadable "private_key".');
  }
}

/**
 * Log fields for a rejected send. Codes, statuses and rejected field names are always safe to log. FCM's own text can
 * echo request values, so it is added only at debug level, with the device token redacted.
 */
export function describeFcmFailure(failure: unknown, token: string): Record<string, unknown> {
  const error = (failure ?? {}) as {
    code?: unknown;
    message?: unknown;
    httpResponse?: { status?: unknown; data?: any };
  };
  const body = error.httpResponse?.data?.error;
  const details: any[] = Array.isArray(body?.details) ? body.details : [];
  const violations: any[] = details
    .filter((detail) => detail?.["@type"] === BAD_REQUEST_TYPE && Array.isArray(detail.fieldViolations))
    .flatMap((detail) => detail.fieldViolations);
  const fcmErrorCode = details.find((detail) => detail?.["@type"] === FCM_ERROR_TYPE)?.errorCode;
  const text = (value: unknown) => (typeof value === "string" ? value : undefined);
  const redact = (value: unknown) => text(value)?.replaceAll(token, "[token]");
  return {
    // The error class only helps when there is no Firebase code, e.g. a TypeError from a bad payload.
    ...(text(error.code) ? {} : { error: failure instanceof Error ? failure.name : typeof failure }),
    code: text(error.code),
    httpStatus: typeof error.httpResponse?.status === "number" ? error.httpResponse.status : undefined,
    status: text(body?.status),
    fcmErrorCode: text(fcmErrorCode),
    fields: violations.map((violation) => text(violation?.field)).filter(Boolean),
    ...(isDebugLogging()
      ? {
          message: redact(error.message),
          violations: violations.map((violation) => `${text(violation?.field)}: ${redact(violation?.description)}`),
        }
      : {}),
  };
}

/** Firebase Admin handles FCM v1 authentication using the mounted service-account key. */
export function createFcmProvider(config: RelayConfig): DeliveryProvider {
  if (!config.fcmCredentialsFile) throw new ConfigurationError("Set GOOGLE_APPLICATION_CREDENTIALS to enable FCM.");
  const account = loadServiceAccount(config.fcmCredentialsFile, config.fcmProjectId);
  const app = initializeApp({ credential: account.credential, projectId: account.projectId }, "refract-push");
  const messaging = getMessaging(app);
  log.info("fcm_configured", {
    projectId: account.projectId,
    clientEmail: account.clientEmail,
    credentialsFile: account.path,
  });
  return {
    async send(target, instance) {
      try {
        return { status: "accepted", providerId: await messaging.send(fcmPayload(target, instance)) };
      } catch (failure) {
        log.warn("fcm_send_failed", {
          deviceId: target.deviceId,
          applicationId: target.applicationId,
          tokenHash: tokenFingerprint(target.token),
          ...describeFcmFailure(failure, target.token),
        });
        const reported = (failure as { code?: string })?.code;
        // Provider messages may include device tokens; return only a bounded error code.
        const code = reported && /^messaging\/[a-z-]{1,80}$/.test(reported) ? reported : "fcm_unavailable";
        return {
          status: "failed",
          error: {
            code,
            tokenInvalid: [
              "messaging/registration-token-not-registered",
              "messaging/invalid-registration-token",
            ].includes(code),
            retryable: [
              "fcm_unavailable",
              "messaging/server-unavailable",
              "messaging/internal-error",
              "messaging/quota-exceeded",
              "messaging/unknown-error",
            ].includes(code),
          },
        };
      }
    },
    close: () => deleteApp(app),
  };
}
