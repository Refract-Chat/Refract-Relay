import { createHash, createPrivateKey, randomUUID, sign, type KeyObject } from "node:crypto";
import { PUSH_RELAY_HEADERS, pushRelaySigningString } from "@refract-chat/sdk";

/** Client-side signing helper used by the smoke-test CLI and available for backend integration. */
export function signedPushHeaders(options: {
  token: string;
  instance: string;
  audience: string;
  privateKey: KeyObject | string;
  method: string;
  path: string;
  body: string;
  timestamp?: string;
  nonce?: string;
}): Record<string, string> {
  const timestamp = options.timestamp ?? String(Math.floor(Date.now() / 1000));
  const nonce = options.nonce ?? randomUUID();
  const key = typeof options.privateKey === "string" ? createPrivateKey(options.privateKey) : options.privateKey;
  if (key.asymmetricKeyType !== "ed25519") throw new Error("Use the backend's Ed25519 identity private key.");
  const signed = pushRelaySigningString({
    ...options,
    timestamp,
    nonce,
    bodyHash: createHash("sha256").update(options.body).digest("hex"),
  });
  return {
    Authorization: `Bearer ${options.token}`,
    "Content-Type": "application/json",
    [PUSH_RELAY_HEADERS.instance]: options.instance,
    [PUSH_RELAY_HEADERS.timestamp]: timestamp,
    [PUSH_RELAY_HEADERS.nonce]: nonce,
    [PUSH_RELAY_HEADERS.signature]: sign(null, Buffer.from(signed), key).toString("base64"),
  };
}
