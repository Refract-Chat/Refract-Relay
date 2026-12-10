import { createPublicKey, type KeyObject } from "node:crypto";

/** Accept PEM exports and the base64 SPKI DER published in a backend's well-known file. */
export function backendPublicKey(value: string): KeyObject {
  const key = value.includes("-----BEGIN")
    ? createPublicKey(value)
    : createPublicKey({ key: Buffer.from(value, "base64"), format: "der", type: "spki" });
  if (key.asymmetricKeyType !== "ed25519") throw new Error("The backend identity key must be Ed25519.");
  return key;
}

export const publicKeyBase64 = (key: KeyObject): string =>
  (key.type === "private" ? createPublicKey(key) : key).export({ type: "spki", format: "der" }).toString("base64");
