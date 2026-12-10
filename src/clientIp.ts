import type { IncomingHttpHeaders } from "node:http";
import { BlockList, isIP } from "node:net";
import type { RelayConfig } from "./config.js";
import { log } from "./log.js";

// Mirrors the Refract.Chat backend's client-address resolution (its backend/src/middleware/security.ts), so both services read
// TRUST_PROXY, TRUST_PROXY_IPS and TRUST_PROXY_HEADER the same way. It needs node:net, so it can't live in the SDK.

/** Canonical form, with IPv6-mapped IPv4 (`::ffff:10.0.0.1`) as plain IPv4. */
export function normalizeIp(ip: string): string {
  const value = ip.trim().toLowerCase();
  if (isIP(value) !== 6 || value.includes("%")) return value;
  const canonical = new URL(`http://[${value}]`).hostname.slice(1, -1);
  const mapped = /^::ffff:([a-f0-9]+):([a-f0-9]+)$/.exec(canonical);
  if (!mapped) return canonical;
  const high = parseInt(mapped[1], 16);
  const low = parseInt(mapped[2], 16);
  return [high >>> 8, high & 255, low >>> 8, low & 255].join(".");
}

const familyOf = (address: string) => (isIP(address) === 6 ? "ipv6" : "ipv4");

/**
 * Trusted proxies as single addresses or CIDR ranges (e.g. the reverse proxy's Docker network). Throws an error whose
 * message is the first entry that is neither; a stray "/" must not become a /0 range that trusts every address.
 */
export function trustedProxyList(entries: readonly string[]): BlockList {
  const list = new BlockList();
  for (const entry of entries) {
    const [, rawAddress, prefix] = /^([^/]+)(?:\/(\d{1,3}))?$/.exec(entry.trim()) ?? [];
    const address = normalizeIp(rawAddress ?? "");
    try {
      if (!isIP(address) || address.includes("%")) throw new Error();
      if (prefix === undefined) list.addAddress(address, familyOf(address));
      else list.addSubnet(address, Number(prefix), familyOf(address));
    } catch {
      throw new Error(entry);
    }
  }
  return list;
}

/**
 * Resolve the address a request really came from. A forwarded header is only believed when the direct peer is a
 * trusted proxy, and is walked from the right past every trusted hop; anyone else could put any address there.
 */
export function clientIpResolver({ enabled, ips, header }: RelayConfig["trustProxy"]) {
  const proxies = trustedProxyList(enabled ? ips : []);
  const isTrusted = (address: string) => isIP(address) > 0 && proxies.check(address, familyOf(address));
  const names = [...new Set([header, "X-Forwarded-For", "X-Real-IP"].map((name) => name.toLowerCase()))];
  // Peers already reported, bounded so a flood of spoofed headers can't grow it or the log.
  const warned = new Set<string>();
  return (remoteAddress: string | undefined, headers: IncomingHttpHeaders): string => {
    let client = normalizeIp(remoteAddress ?? "");
    const forwarded = names
      .map((name) => headers[name])
      .map((value) => (Array.isArray(value) ? value[0] : value))
      .find(Boolean);
    if (forwarded && !isTrusted(client) && !warned.has(client) && warned.size < 50) {
      // When this peer is really the reverse proxy, every client shares its address.
      warned.add(client);
      log.warn("forwarded_ip_ignored", {
        peer: client,
        trustProxy: enabled,
        hint: "If this peer is your reverse proxy, set TRUST_PROXY=true and add it (or its network) to TRUST_PROXY_IPS.",
      });
    }
    for (const hop of forwarded?.split(",").reverse() ?? []) {
      if (!isTrusted(client)) break;
      const address = normalizeIp(hop);
      if (!isIP(address) || address.includes("%")) break;
      client = address;
    }
    return client;
  };
}
