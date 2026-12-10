import { PUSH_DELIVERY_FIELDS, type IPushRelayPush } from "@refract-chat/sdk";
import type { Message } from "firebase-admin/messaging";

/**
 * How long Google or Apple keep trying a device that is offline. The same for
 * every push, since the relay cannot tell a call from a message; the app shows
 * a call that arrives late as missed.
 */
export const PUSH_TTL_SECONDS = 3600;

/** What an iOS device shows if its notification service extension cannot open the push. */
export const APNS_PLACEHOLDER_BODY = "New notification";

/**
 * FCM: a data-only message. With no title or text, expo-notifications shows
 * nothing itself and hands it to the app's background task, which opens the
 * ciphertext and builds the notification. `instance` is the sending instance
 * as this relay authenticated it.
 */
export function fcmPayload(push: IPushRelayPush, instance: string): Message {
  return {
    token: push.token,
    data: { [PUSH_DELIVERY_FIELDS.payload]: push.payload, [PUSH_DELIVERY_FIELDS.instance]: instance },
    android: { priority: "high", ttl: PUSH_TTL_SECONDS * 1000, restrictedPackageName: push.applicationId },
  };
}

/** APNs: an alert the app's notification service extension rewrites from the ciphertext before it is shown. */
export function apnsPayload(push: IPushRelayPush, instance: string): string {
  return JSON.stringify({
    aps: { alert: { body: APNS_PLACEHOLDER_BODY }, "mutable-content": 1, sound: "default" },
    [PUSH_DELIVERY_FIELDS.payload]: push.payload,
    [PUSH_DELIVERY_FIELDS.instance]: instance,
  });
}
