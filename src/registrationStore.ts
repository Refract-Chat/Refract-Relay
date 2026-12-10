import { createHash } from "node:crypto";
import type { RelayRedisClient } from "./redisClient.js";
import type { IPushRelayRegistration } from "@refract-chat/sdk";
import type { ClientToken } from "./accessStore.js";

export interface RegistrationRecord extends IPushRelayRegistration {
  publicKey: string;
  requestedFrom: string;
}

export interface RegistrationStore {
  get(id: string): Promise<RegistrationRecord | null>;
  latest(instance: string, fingerprint: string): Promise<RegistrationRecord | null>;
  create(record: RegistrationRecord, previousId: string | null): Promise<boolean>;
  /** Compare-and-set the request and, on approval, atomically replace the instance's grant. */
  update(previous: RegistrationRecord, next: RegistrationRecord, grant?: ClientToken): Promise<boolean>;
  list(): Promise<RegistrationRecord[]>;
}

const requestKey = (id: string) => `push:registration:${id}`;
const latestKey = (record: Pick<RegistrationRecord, "instance" | "keyFingerprint">) =>
  `push:enrollment:${createHash("sha256")
    .update(record.instance + "\n" + record.keyFingerprint)
    .digest("hex")}`;
const instanceKey = (instance: string) => `push:instance-grant:${instance}`;
const retention = (record: RegistrationRecord) =>
  record.expiresAt
    ? Math.floor(Date.parse(record.expiresAt) / 1000) + 30 * 86400
    : Math.floor(Date.now() / 1000) + 30 * 86400;

const CREATE = `
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
if (redis.call('GET', KEYS[2]) or '') ~= ARGV[2] then return 0 end
redis.call('SET', KEYS[1], ARGV[1], 'EXAT', ARGV[3])
redis.call('SET', KEYS[2], ARGV[4], 'EXAT', ARGV[3])
return 1
`;

const UPDATE = `
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
if ARGV[4] ~= '' then
  if (redis.call('GET', KEYS[3]) or '') ~= ARGV[7] then return 0 end
  redis.call('SET', KEYS[4], ARGV[4], 'EXAT', ARGV[5])
  redis.call('SET', KEYS[3], ARGV[6], 'EXAT', ARGV[5])
  if ARGV[7] ~= '' then redis.call('DEL', KEYS[5]) end
end
redis.call('SET', KEYS[1], ARGV[2], 'EXAT', ARGV[3])
if redis.call('GET', KEYS[2]) == ARGV[8] then redis.call('EXPIREAT', KEYS[2], ARGV[3]) end
return 1
`;

export function createRegistrationStore(client: RelayRedisClient): RegistrationStore {
  const get = async (id: string): Promise<RegistrationRecord | null> => {
    const json = await client.get(requestKey(id));
    return json ? JSON.parse(json) : null;
  };
  return {
    get,
    async latest(instance, keyFingerprint) {
      const id = await client.get(latestKey({ instance, keyFingerprint }));
      return id ? get(id) : null;
    },
    async create(record, previousId) {
      return (
        (await client.eval(CREATE, {
          keys: [requestKey(record.id), latestKey(record)],
          arguments: [JSON.stringify(record), previousId ?? "", String(retention(record)), record.id],
        })) === 1
      );
    },
    async update(previous, next, grant) {
      const priorTokenId = grant ? await client.get(instanceKey(previous.instance)) : null;
      return (
        (await client.eval(UPDATE, {
          keys: [
            requestKey(previous.id),
            latestKey(previous),
            instanceKey(previous.instance),
            `push:token:${grant?.id ?? "unused"}`,
            `push:token:${priorTokenId ?? "unused"}`,
          ],
          arguments: [
            JSON.stringify(previous),
            JSON.stringify(next),
            String(retention(next)),
            grant ? JSON.stringify(grant) : "",
            String(grant?.expiresAt ?? 0),
            grant?.id ?? "",
            priorTokenId ?? "",
            previous.id,
          ],
        })) === 1
      );
    },
    async list() {
      const records: RegistrationRecord[] = [];
      for await (const keys of client.scanIterator({ MATCH: "push:registration:*", COUNT: 200 })) {
        for (const value of await client.mGet(keys)) if (value) records.push(JSON.parse(value));
      }
      return records.sort((a, b) => b.createdAt.localeCompare(a.createdAt) || b.id.localeCompare(a.id));
    },
  };
}
