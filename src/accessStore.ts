import type { RelayRedisClient } from "./redisClient.js";

/** One issued JWT's identity binding and quota. Removing this row revokes the JWT immediately. */
export interface ClientToken {
  id: string;
  instance: string;
  publicKey: string;
  issuedAt: number;
  expiresAt: number;
  requestsPerMinute: number;
  devicesPerMinute: number;
}

/** One request that presented a token's valid JWT, whether or not it was then accepted. */
export interface UsageEvent {
  ip: string;
  refused: boolean;
  /** Devices in an accepted push, and how many of them the providers accepted. */
  targets: number;
  accepted: number;
}

/** A token's use so far. It expires with the token, so a revoked token's use can still be reviewed until then. */
export interface TokenUsage {
  instance: string;
  firstSeenAt: string;
  lastSeenAt: string;
  lastIp: string;
  requests: number;
  refused: number;
  targets: number;
  accepted: number;
  /** Most recent first, at most USAGE_ADDRESSES of them. */
  addresses: { ip: string; lastSeenAt: string }[];
}

export const USAGE_ADDRESSES = 20;

export interface AccessStore {
  saveToken(token: ClientToken): Promise<void>;
  getToken(id: string): Promise<ClientToken | null>;
  revokeToken(id: string): Promise<void>;
  recordUsage(token: ClientToken, event: UsageEvent): Promise<void>;
  getUsage(id: string): Promise<TokenUsage | null>;
  /** Ids with an active grant or remaining usage (revoked but not yet expired); for the operator CLI. */
  listTokenIds(): Promise<string[]>;
  consumeNonce(id: string, nonce: string, seconds: number): Promise<boolean>;
  consumeRate(
    id: string,
    bucket: "requests" | "devices",
    amount: number,
    limit: number,
  ): Promise<{ allowed: boolean; retryAfter: number }>;
}

// Redis executes this atomically: concurrent requests cannot overspend the same token's quota.
const RATE_SCRIPT = `
local used = tonumber(redis.call('GET', KEYS[1]) or '0')
local amount = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
if used + amount > limit then
  return {0, math.max(1, redis.call('TTL', KEYS[1]))}
end
redis.call('INCRBY', KEYS[1], amount)
if used == 0 then redis.call('EXPIRE', KEYS[1], 60) end
return {1, math.max(1, redis.call('TTL', KEYS[1]))}
`;

export function createAccessStore(client: RelayRedisClient): AccessStore {
  return {
    async saveToken(token) {
      await client.set(`push:token:${token.id}`, JSON.stringify(token), { EXAT: token.expiresAt });
    },
    async getToken(id) {
      const value = await client.get(`push:token:${id}`);
      return value ? (JSON.parse(value) as ClientToken) : null;
    },
    async revokeToken(id) {
      await client.del(`push:token:${id}`);
    },
    async recordUsage(token, { ip, refused, targets, accepted }) {
      const key = `push:usage:${token.id}`;
      const addresses = `${key}:ips`;
      // Milliseconds: equal scores sort by address, which would trim a newer address before an older one.
      const now = Date.now();
      await client
        .multi()
        .hSetNX(key, "firstSeenAt", String(now))
        .hSet(key, { instance: token.instance, lastSeenAt: now, lastIp: ip })
        .hIncrBy(key, "requests", 1)
        .hIncrBy(key, "refused", refused ? 1 : 0)
        .hIncrBy(key, "targets", targets)
        .hIncrBy(key, "accepted", accepted)
        .zAdd(addresses, { score: now, value: ip })
        // Keep only the newest addresses, so a leaked JWT tried from many hosts can't grow this without bound.
        .zRemRangeByRank(addresses, 0, -(USAGE_ADDRESSES + 1))
        .expireAt(key, token.expiresAt)
        .expireAt(addresses, token.expiresAt)
        .exec();
    },
    async getUsage(id) {
      const key = `push:usage:${id}`;
      const [fields, addresses] = await Promise.all([
        client.hGetAll(key),
        client.zRangeWithScores(`${key}:ips`, 0, -1),
      ]);
      if (!fields.firstSeenAt) return null;
      const time = (milliseconds: string | number) => new Date(Number(milliseconds)).toISOString();
      return {
        instance: fields.instance,
        firstSeenAt: time(fields.firstSeenAt),
        lastSeenAt: time(fields.lastSeenAt),
        lastIp: fields.lastIp,
        requests: Number(fields.requests),
        refused: Number(fields.refused),
        targets: Number(fields.targets),
        accepted: Number(fields.accepted),
        addresses: addresses
          .sort((a, b) => b.score - a.score)
          .map(({ value, score }) => ({ ip: value, lastSeenAt: time(score) })),
      };
    },
    async listTokenIds() {
      const ids = new Set<string>();
      for (const match of ["push:token:*", "push:usage:*"]) {
        for await (const keys of client.scanIterator({ MATCH: match, COUNT: 500 })) {
          for (const key of keys) ids.add(key.split(":")[2]);
        }
      }
      return [...ids];
    },
    async consumeNonce(id, nonce, seconds) {
      return (await client.set(`push:nonce:${id}:${nonce}`, "1", { NX: true, EX: seconds })) === "OK";
    },
    async consumeRate(id, bucket, amount, limit) {
      const result = (await client.eval(RATE_SCRIPT, {
        keys: [`push:rate:${id}:${bucket}`],
        arguments: [String(amount), String(limit)],
      })) as number[];
      return { allowed: result[0] === 1, retryAfter: result[1] };
    },
  };
}
