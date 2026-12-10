import { lookup } from "node:dns/promises";
import { get } from "node:https";
import { isIP } from "node:net";
import { PUSH_RELAY_WELL_KNOWN_PATH, FEDERATION_WELL_KNOWN_PATH } from "@refract-chat/sdk";
import { normalizeIp, trustedProxyList } from "./clientIp.js";
import { instanceDomain } from "./auth.js";
import { backendPublicKey, publicKeyBase64 } from "./keys.js";

const blocked = trustedProxyList([
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.0.0/24",
  "192.0.2.0/24",
  "192.168.0.0/16",
  "198.18.0.0/15",
  "198.51.100.0/24",
  "203.0.113.0/24",
  "224.0.0.0/3",
  "2001::/23",
  "2001:db8::/32",
  "2002::/16",
  "3fff::/20",
]);
const globalV6 = trustedProxyList(["2000::/3"]);
export function publicDiscoveryAddress(address: string): boolean {
  const normalized = normalizeIp(address);
  const family = isIP(normalized);
  return (
    family > 0 &&
    !blocked.check(normalized, family === 6 ? "ipv6" : "ipv4") &&
    (family === 4 || globalV6.check(normalized, "ipv6"))
  );
}

/** Operator-triggered HTTPS discovery. Pin a validated DNS answer so rebinding cannot reach private services. */
export async function discoverBackendKey(input: string): Promise<string> {
  const instance = instanceDomain(input);
  const url = new URL(`https://${instance}${PUSH_RELAY_WELL_KNOWN_PATH}`);
  const addresses = await lookup(url.hostname, { all: true });
  if (!addresses.length || addresses.some(({ address }) => !publicDiscoveryAddress(address)))
    throw new Error(
      "Discovery requires public addresses. For an offline backend, verify its key and use --public-key-file.",
    );
  const pinned = addresses[0];
  const read = (path: string) =>
    new Promise<{ status: number; body: string }>((resolve, reject) => {
      const request = get(
        new URL(path, url),
        {
          // Node can request all answers when family auto-selection is enabled; give it only the pinned address.
          lookup: (_host, options, callback) => {
            if (typeof options === "object" && options.all) callback(null, [pinned]);
            else callback(null, pinned.address, pinned.family);
          },
          signal: AbortSignal.timeout(8000),
          headers: { Accept: "application/json" },
        },
        (response) => {
          const chunks: Buffer[] = [];
          let size = 0;
          response.on("data", (chunk: Buffer) => {
            size += chunk.length;
            if (size > 8192) request.destroy(new Error("The backend discovery response is too large."));
            else chunks.push(chunk);
          });
          response.on("error", reject);
          response.on("end", () =>
            resolve({ status: response.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }),
          );
        },
      );
      request.on("error", () =>
        reject(new Error("Could not discover the backend key over HTTPS. Check its public discovery endpoint.")),
      );
    });
  let response = await read(PUSH_RELAY_WELL_KNOWN_PATH);
  if (response.status === 404) response = await read(FEDERATION_WELL_KNOWN_PATH);
  if (response.status !== 200)
    throw new Error("Could not discover the backend key. Use --public-key-file for a verified offline backend.");
  let body;
  try {
    body = JSON.parse(response.body);
  } catch {
    throw new Error("The backend discovery response is not valid JSON.");
  }
  if (body.base_url !== instance || typeof body.public_key !== "string" || body.public_key.length > 1024)
    throw new Error("The discovery response does not match the requested backend instance.");
  return publicKeyBase64(backendPublicKey(body.public_key));
}
