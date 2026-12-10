import "dotenv/config";
import { createClient } from "redis";
import { createRelayApp } from "./app.js";
import { ConfigurationError, describeConfig, readConfig } from "./config.js";
import { configureLogging, describeUnexpectedError, log } from "./log.js";
import { ApnsProvider } from "./providers/apns.js";
import { createFcmProvider } from "./providers/fcm.js";
import type { Providers } from "./providers/provider.js";
import { createReceiptStore } from "./store.js";
import { createAccessStore } from "./accessStore.js";
import { RelayAuth } from "./auth.js";
import { createRegistrationStore } from "./registrationStore.js";
import { RelayRegistrations } from "./registrations.js";

try {
  const config = readConfig();
  configureLogging(config.logLevel);
  log.info("config_loaded", describeConfig(config));
  const redis = createClient({
    RESP: 2,
    url: config.redisUrl,
    disableOfflineQueue: true,
    socket: { connectTimeout: 5000, reconnectStrategy: (retries) => Math.min(500 * (retries + 1), 5000) },
  });
  // Redis/provider errors can contain URLs or tokens. Log event names and error codes, never messages or credentials.
  redis.on("error", (error) => log.error("redis_unavailable", { code: error?.code ?? error?.name }));
  redis.on("ready", () => log.info("redis_ready"));
  const providers: Providers = {
    android: config.fcmEnabled ? createFcmProvider(config) : undefined,
    ios: config.apns ? new ApnsProvider(config.apns) : undefined,
  };
  // Connect storage before accepting requests, so no push is submitted without a receipt store.
  await redis.connect();
  const access = createAccessStore(redis);
  const auth = new RelayAuth(config, access);
  const registrations = new RelayRegistrations(config, createRegistrationStore(redis), access, auth);
  const app = createRelayApp(
    config,
    createReceiptStore(redis, config.receiptTtlSeconds),
    providers,
    auth,
    registrations,
  );
  const server = app.listen(config.port, config.host, () => {
    log.info("listening", {
      host: config.host,
      port: config.port,
      providers: { fcm: !!providers.android, apns: !!providers.ios },
    });
  });
  // Requests are small (256 KB at most), so drop connections that are slow to send one rather than holding them for
  // Node's five-minute default. These cover receiving the request only, not the time spent sending pushes.
  server.headersTimeout = 10000;
  server.requestTimeout = 30000;
  server.on("error", (error: NodeJS.ErrnoException) => {
    // For example EADDRINUSE when another relay already holds the port.
    log.error("http_start_failed", { code: error.code });
    process.exit(1);
  });
  let stopping = false;
  // Give in-flight submissions time to finish saving their receipts, then close provider/Redis connections.
  const stop = () => {
    if (stopping) return;
    stopping = true;
    log.info("stopping");
    server.close(
      () =>
        void (async () => {
          await Promise.all([redis.quit(), ...Object.values(providers).map((provider) => provider?.close?.())]);
          process.exit(0);
        })().catch(() => process.exit(1)),
    );
    setTimeout(() => process.exit(1), 15000).unref();
  };
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
} catch (error) {
  // Configuration diagnostics contain names and paths. Unexpected Redis/provider messages may contain credentials.
  log.error(
    "startup_failed",
    error instanceof ConfigurationError
      ? { message: error.message }
      : {
          message: "Check Redis and provider credential configuration.",
          ...describeUnexpectedError(error),
        },
  );
  process.exit(1);
}
