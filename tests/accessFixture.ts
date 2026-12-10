import { USAGE_ADDRESSES, type AccessStore, type ClientToken, type TokenUsage } from "../src/accessStore.js";

/** Unit-test storage only. Real Redis atomicity/expiry is covered by redis.integration.ts. */
export function memoryAccessStore(): AccessStore {
  const tokens = new Map<string, ClientToken>();
  const nonces = new Set<string>();
  const counters = new Map<string, number>();
  const usage = new Map<string, TokenUsage>();
  return {
    async saveToken(token) {
      tokens.set(token.id, structuredClone(token));
    },
    async getToken(id) {
      return tokens.get(id) ?? null;
    },
    async revokeToken(id) {
      tokens.delete(id);
    },
    async recordUsage(token, event) {
      const now = new Date().toISOString();
      const entry = usage.get(token.id) ?? {
        instance: token.instance,
        firstSeenAt: now,
        lastSeenAt: now,
        lastIp: event.ip,
        requests: 0,
        refused: 0,
        targets: 0,
        accepted: 0,
        addresses: [],
      };
      entry.lastSeenAt = now;
      entry.lastIp = event.ip;
      entry.requests++;
      entry.refused += event.refused ? 1 : 0;
      entry.targets += event.targets;
      entry.accepted += event.accepted;
      entry.addresses = [
        { ip: event.ip, lastSeenAt: now },
        ...entry.addresses.filter((address) => address.ip !== event.ip),
      ].slice(0, USAGE_ADDRESSES);
      usage.set(token.id, entry);
    },
    async getUsage(id) {
      return structuredClone(usage.get(id)) ?? null;
    },
    async listTokenIds() {
      return [...new Set([...tokens.keys(), ...usage.keys()])];
    },
    async consumeNonce(id, nonce) {
      const key = `${id}:${nonce}`;
      if (nonces.has(key)) return false;
      nonces.add(key);
      return true;
    },
    async consumeRate(id, bucket, amount, limit) {
      const key = `${id}:${bucket}`;
      const used = counters.get(key) ?? 0;
      if (used + amount > limit) return { allowed: false, retryAfter: 60 };
      counters.set(key, used + amount);
      return { allowed: true, retryAfter: 60 };
    },
  };
}
