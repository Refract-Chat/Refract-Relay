import type { IPushRelayReceipt } from "@refract-chat/sdk";
import type { RelayRedisClient } from "./redisClient.js";

export interface ReceiptStore {
  ping(): Promise<void>;
  save(receipt: IPushRelayReceipt, instance: string): Promise<void>;
  get(id: string, instance: string): Promise<IPushRelayReceipt | null>;
}

export const receiptKey = (id: string, instance: string) => `push:receipt:${instance}:${id}`;

/** Store send outcomes in the relay's own Redis. Each save refreshes retention, and expired receipts disappear. */
export function createReceiptStore(client: RelayRedisClient, ttlSeconds: number): ReceiptStore {
  return {
    async ping() {
      await client.ping();
    },
    async save(receipt, instance) {
      await client.set(receiptKey(receipt.id, instance), JSON.stringify(receipt), { EX: ttlSeconds });
    },
    async get(id, instance) {
      const saved = await client.get(receiptKey(id, instance));
      return saved ? (JSON.parse(saved) as IPushRelayReceipt) : null;
    },
  };
}
