import type { IPushRelayPush, IPushRelayResult } from "@refract-chat/sdk";

export type DeliveryResult = Omit<IPushRelayResult, "deviceId" | "platform">;
export interface DeliveryProvider {
  /** `instance` is the authenticated sending instance, stamped on what the device receives. */
  send(push: IPushRelayPush, instance: string): Promise<DeliveryResult>;
  close?(): Promise<void> | void;
}
export interface Providers {
  android?: DeliveryProvider;
  ios?: DeliveryProvider;
}
