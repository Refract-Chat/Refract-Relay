import type { createClient } from "redis";

// The relay explicitly uses RESP2. Derive the storage contract from that client
// instead of RedisClientType's protocol default, which changed to RESP3 in node-redis 6.
export type RelayRedisClient = ReturnType<typeof createClient<{}, {}, {}, 2, {}>>;
