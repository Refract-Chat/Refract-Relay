import {
  PUSH_CIPHERTEXT_MAX_LENGTH,
  PUSH_RELAY_MAX_PUSHES,
  type IPushRelayPush,
  type IPushRelayRequest,
} from "@refract-chat/sdk";
import { apnsPayload, fcmPayload } from "./payload.js";

export class InputError extends Error {}
const object = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const invalid = (message: string): never => {
  throw new InputError(message);
};
const CIPHERTEXT = new RegExp(`^[A-Za-z0-9_-]{1,${PUSH_CIPHERTEXT_MAX_LENGTH}}$`);

/**
 * Check the complete batch before sending. Each push is a device and an opaque
 * ciphertext only that device can open: the relay never learns who a push is
 * for, who sent it or what it says. `instance` is the authenticated sender,
 * which the delivered message carries.
 */
export function validatePushRequest(
  input: unknown,
  allowedApplicationIds: string[],
  instance: string,
): IPushRelayRequest {
  if (
    !object(input) ||
    !Array.isArray(input.pushes) ||
    input.pushes.length < 1 ||
    input.pushes.length > PUSH_RELAY_MAX_PUSHES
  ) {
    return invalid(`Supply between 1 and ${PUSH_RELAY_MAX_PUSHES} pushes.`);
  }
  const pushes: IPushRelayPush[] = input.pushes.map((push: unknown) => {
    if (
      !object(push) ||
      typeof push.deviceId !== "string" ||
      !/^[A-Za-z0-9_-]{16,64}$/.test(push.deviceId) ||
      (push.platform !== "android" && push.platform !== "ios") ||
      typeof push.applicationId !== "string" ||
      !allowedApplicationIds.includes(push.applicationId) ||
      typeof push.token !== "string" ||
      !/^[\x21-\x7e]{1,4096}$/.test(push.token) ||
      /^(Expo|Exponent)PushToken\[/.test(push.token)
    ) {
      return invalid("Each push needs a deviceId, native token, platform and allowed applicationId.");
    }
    if (push.platform === "ios" && !/^(?:[a-f0-9]{2})+$/i.test(push.token))
      return invalid("An APNs token must be hex-encoded bytes.");
    if (
      push.apnsEnvironment !== undefined &&
      push.apnsEnvironment !== "sandbox" &&
      push.apnsEnvironment !== "production"
    )
      return invalid("apnsEnvironment must be sandbox or production.");
    if (typeof push.payload !== "string" || !CIPHERTEXT.test(push.payload))
      return invalid(
        `Each push needs its encrypted payload as base64url, at most ${PUSH_CIPHERTEXT_MAX_LENGTH} characters.`,
      );
    return {
      deviceId: push.deviceId,
      platform: push.platform,
      applicationId: push.applicationId,
      token: push.token,
      apnsEnvironment: push.apnsEnvironment,
      payload: push.payload,
    };
  });
  if (
    new Set(pushes.map((push) => push.deviceId)).size !== pushes.length ||
    new Set(pushes.map((push) => `${push.platform}:${push.applicationId}:${push.token}`)).size !== pushes.length
  ) {
    return invalid("Do not repeat a device or native token in one request.");
  }
  for (const push of pushes) {
    const delivered =
      push.platform === "ios" ? apnsPayload(push, instance) : JSON.stringify(fcmPayload(push, instance));
    if (Buffer.byteLength(delivered, "utf8") > 4096)
      return invalid("A push exceeds the provider's 4096-byte payload limit.");
  }
  return { pushes };
}
