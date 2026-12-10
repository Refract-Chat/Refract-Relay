import type { AccessStore } from "../src/accessStore.js";
import type { RegistrationRecord, RegistrationStore } from "../src/registrationStore.js";

export function memoryRegistrationStore(access: AccessStore): RegistrationStore {
  const records = new Map<string, RegistrationRecord>();
  const latest = new Map<string, string>();
  const grants = new Map<string, string>();
  const binding = (record: Pick<RegistrationRecord, "instance" | "keyFingerprint">) =>
    record.instance + ":" + record.keyFingerprint;
  return {
    async get(id) {
      return structuredClone(records.get(id)) ?? null;
    },
    async latest(instance, keyFingerprint) {
      return structuredClone(records.get(latest.get(binding({ instance, keyFingerprint })) ?? "")) ?? null;
    },
    async create(record, previousId) {
      if (records.has(record.id) || (latest.get(binding(record)) ?? null) !== previousId) return false;
      records.set(record.id, structuredClone(record));
      latest.set(binding(record), record.id);
      return true;
    },
    async update(previous, next, grant) {
      if (JSON.stringify(records.get(previous.id)) !== JSON.stringify(previous)) return false;
      // Model the atomic script before yielding to async storage.
      records.set(next.id, structuredClone(next));
      if (grant) {
        const prior = grants.get(grant.instance);
        grants.set(grant.instance, grant.id);
        await access.saveToken(grant);
        if (prior) await access.revokeToken(prior);
      }
      return true;
    },
    async list() {
      return [...records.values()]
        .map((record) => structuredClone(record))
        .sort((a, b) => b.createdAt.localeCompare(a.createdAt) || b.id.localeCompare(a.id));
    },
  };
}
