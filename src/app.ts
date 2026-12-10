import { randomUUID } from "node:crypto";
import express, { type ErrorRequestHandler, type Request, type Response } from "express";
import type { IPushRelayReceipt, IPushRelayResponse, IPushRelayResult } from "@refract-chat/sdk";
import type { RelayConfig } from "./config.js";
import type { Providers } from "./providers/provider.js";
import type { ReceiptStore } from "./store.js";
import { InputError, validatePushRequest } from "./validation.js";
import { AccessError, type RelayAuth } from "./auth.js";
import type { ClientToken } from "./accessStore.js";
import { clientIpResolver } from "./clientIp.js";
import { describeUnexpectedError, log, tokenFingerprint } from "./log.js";
import { registrationView, type RelayRegistrations } from "./registrations.js";

/** Send a bounded error; the request log line reports the same error. */
function fail(response: Response, status: number, error: { code: string; message?: string }) {
  response.locals.error = error;
  response.status(status).json({ success: false, error });
}

/** The relay's HTTP surface; dependencies are supplied so tests never contact real push providers. */
export function createRelayApp(
  config: RelayConfig,
  store: ReceiptStore,
  providers: Providers,
  auth: RelayAuth,
  registrations?: RelayRegistrations,
) {
  const app = express();
  const clientIp = clientIpResolver(config.trustProxy);
  app.disable("x-powered-by");
  app.use((request, response, next) => {
    response.setHeader("Cache-Control", "no-store");
    response.setHeader("X-Content-Type-Options", "nosniff");
    // One line per request. Probes log at debug so container health checks don't flood the log.
    const started = performance.now();
    const ip = clientIp(request.socket.remoteAddress, request.headers) || "unknown";
    response.on("finish", () => {
      const path = request.originalUrl.split("?")[0].slice(0, 200);
      const status = response.statusCode;
      const client: ClientToken | undefined = response.locals.client;
      log[
        path === "/healthz" || path === "/readyz" ? "debug" : status >= 500 ? "error" : status >= 400 ? "warn" : "info"
      ]("http_request", {
        method: request.method,
        path,
        status,
        durationMs: Math.round(performance.now() - started),
        ip,
        instance: client?.instance,
        tokenId: client?.id,
        error: response.locals.error?.code,
        reason: response.locals.error?.message,
      });
      // Includes requests refused after the JWT checked out (bad signature, replay, quota), so a leaked JWT shows up
      // with the addresses that tried it.
      if (client) {
        auth
          .recordUsage(client, {
            ip,
            refused: status >= 400,
            targets: response.locals.targets ?? 0,
            accepted: response.locals.accepted ?? 0,
          })
          .catch((error) => log.warn("usage_record_failed", { tokenId: client.id, code: error?.code ?? error?.name }));
      }
    });
    next();
  });
  // Public probes: liveness only needs the process; readiness also needs the relay's Redis.
  app.get("/healthz", (_request, response) => response.json({ success: true }));
  app.get("/readyz", async (_request, response) => {
    try {
      await store.ping();
      response.json({ success: true, providers: { fcm: !!providers.android, apns: !!providers.ios } });
    } catch {
      fail(response, 503, { code: "redis_unavailable" });
    }
  });
  // Enrollment is signed with the instance key before a JWT exists. Approval stays in the operator CLI.
  if (registrations) {
    const enrollment = express.Router();
    enrollment.use(async (request, _response, next) => {
      await registrations.limit(
        clientIp(request.socket.remoteAddress, request.headers) || "unknown",
        request.method === "POST" && request.path === "/",
      );
      next();
    });
    enrollment.use(express.raw({ type: "application/json", limit: "8kb", inflate: false }));
    const signed = (request: Request) => {
      if (
        !Buffer.isBuffer(request.body) &&
        (Number(request.headers["content-length"] ?? 0) > 0 || request.headers["transfer-encoding"])
      )
        throw new InputError("Send request bodies as application/json.");
      return {
        method: request.method,
        path: request.originalUrl,
        headers: request.headers,
        body: Buffer.isBuffer(request.body) ? request.body : Buffer.alloc(0),
      };
    };
    enrollment.post("/", async (request, response) => {
      const proof = signed(request);
      let body;
      try {
        body = JSON.parse(proof.body.toString("utf8"));
      } catch {
        throw new InputError("The request contains invalid JSON.");
      }
      const registration = await registrations.submit(
        body,
        proof,
        clientIp(request.socket.remoteAddress, request.headers) || "unknown",
      );
      response.json({ success: true, registration: registrationView(registration) });
    });
    enrollment.get("/:id", async (request, response) => {
      response.json({
        success: true,
        registration: registrationView(await registrations.read(request.params.id, signed(request))),
      });
    });
    enrollment.post("/:id/claim", async (request, response) => {
      response.json({ success: true, ...(await registrations.claim(request.params.id, signed(request))) });
    });
    enrollment.post("/:id/ack", async (request, response) => {
      response.json({
        success: true,
        registration: registrationView(await registrations.acknowledge(request.params.id, signed(request))),
      });
    });
    app.use("/api/v1/registrations", enrollment);
  }
  // Validate the relay-issued JWT before reading a request body or looking up its backend key.
  app.use("/api/v1", async (request, response, next) => {
    const authorization = request.headers.authorization;
    if (!authorization?.startsWith("Bearer ")) throw new AccessError("unauthorized");
    const token = authorization.slice(7);
    response.locals.client = await auth.authenticate(token);
    response.locals.token = token;
    next();
  });
  // The signature covers the exact bytes, so do not decode JSON or inflate compressed bodies first.
  app.use("/api/v1", express.raw({ type: "application/json", limit: "256kb", inflate: false }));
  app.use("/api/v1", async (request, response, next) => {
    if (
      !Buffer.isBuffer(request.body) &&
      (Number(request.headers["content-length"] ?? 0) > 0 || request.headers["transfer-encoding"])
    ) {
      throw new InputError("Send request bodies as application/json.");
    }
    const body = Buffer.isBuffer(request.body) ? request.body : Buffer.alloc(0);
    await auth.verifyRequest(response.locals.client, response.locals.token, {
      method: request.method,
      path: request.originalUrl,
      headers: request.headers,
      body,
    });
    try {
      request.body = body.length ? JSON.parse(body.toString("utf8")) : {};
    } catch {
      throw new InputError("The request contains invalid JSON.");
    }
    next();
  });

  // Synchronous submission: callers receive a result for every device, including partial failures.
  // The signature checks above proved which registered instance sent this; each push is opaque to the relay.
  app.post("/api/v1/push", async (request, response) => {
    const client: ClientToken = response.locals.client;
    const { pushes } = validatePushRequest(request.body, config.allowedApplicationIds, client.instance);
    if (pushes.some((push) => !providers[push.platform])) {
      fail(response, 503, { code: "provider_not_configured" });
      return;
    }
    await auth.chargeDevices(client, pushes.length);
    const receipt: IPushRelayReceipt = {
      id: randomUUID(),
      status: "sending",
      createdAt: new Date().toISOString(),
      completedAt: null,
      acceptedCount: 0,
      failedCount: 0,
      results: [],
    };
    log.debug("push_received", {
      pushId: receipt.id,
      instance: client.instance,
      targets: pushes.length,
    });
    // Refuse before sending if receipt storage is unavailable.
    try {
      await store.save(receipt, client.instance);
    } catch {
      fail(response, 503, { code: "redis_unavailable" });
      return;
    }
    response.locals.targets = pushes.length;
    // Limit concurrency without a separate worker or queue in this MVP.
    for (let offset = 0; offset < pushes.length; offset += 10) {
      const results = await Promise.all(
        pushes.slice(offset, offset + 10).map(async (target): Promise<IPushRelayResult> => {
          let result: IPushRelayResult;
          try {
            result = {
              deviceId: target.deviceId,
              platform: target.platform,
              ...(await providers[target.platform]!.send(target, client.instance)),
            };
          } catch (error) {
            log.error("provider_threw", {
              pushId: receipt.id,
              platform: target.platform,
              error: error instanceof Error ? error.name : typeof error,
            });
            result = {
              deviceId: target.deviceId,
              platform: target.platform,
              status: "failed",
              error: { code: "provider_unavailable", retryable: true, tokenInvalid: false },
            };
          }
          // Accepted sends are routine; failures already have a provider line with the details.
          log[result.status === "accepted" ? "debug" : "warn"]("push_result", {
            pushId: receipt.id,
            deviceId: target.deviceId,
            platform: target.platform,
            applicationId: target.applicationId,
            tokenHash: tokenFingerprint(target.token),
            status: result.status,
            providerId: result.providerId,
            error: result.error?.code,
            retryable: result.error?.retryable,
            tokenInvalid: result.error?.tokenInvalid,
          });
          return result;
        }),
      );
      receipt.results.push(...results);
    }
    receipt.status = "complete";
    receipt.completedAt = new Date().toISOString();
    receipt.acceptedCount = receipt.results.filter((result) => result.status === "accepted").length;
    receipt.failedCount = receipt.results.length - receipt.acceptedCount;
    response.locals.accepted = receipt.acceptedCount;
    let receiptStored = true;
    try {
      await store.save(receipt, client.instance);
    } catch {
      receiptStored = false;
      log.error("receipt_save_failed", { pushId: receipt.id });
    }
    log.info("push_complete", {
      pushId: receipt.id,
      instance: client.instance,
      accepted: receipt.acceptedCount,
      failed: receipt.failedCount,
      receiptStored,
    });
    // Return provider results even if Redis failed afterwards; a blind retry can duplicate accepted pushes.
    response.json({ success: true, receipt, receiptStored } satisfies IPushRelayResponse);
  });
  // Receipts remain available until their TTL expires; there is no device/user directory in this service.
  app.get("/api/v1/push/:id", async (request, response) => {
    if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(request.params.id))
      throw new InputError("Invalid push id.");
    const receipt = await store.get(request.params.id, response.locals.client.instance);
    if (!receipt) {
      fail(response, 404, { code: "not_found" });
      return;
    }
    response.json({ success: true, receipt, receiptStored: true } satisfies IPushRelayResponse);
  });
  app.use((_request, response) => fail(response, 404, { code: "not_found" }));
  const errors: ErrorRequestHandler = (error, _request, response, _next) => {
    if (error instanceof AccessError) {
      if (error.retryAfter) response.setHeader("Retry-After", error.retryAfter);
      fail(response, error.status, { code: error.code });
      return;
    }
    // body-parser reports client faults (an aborted upload, a wrong Content-Length, a compressed body) as exposed 4xx
    // errors. Mapping those to 503 would let any caller write error-level log lines at will.
    const status =
      error?.type === "entity.too.large"
        ? 413
        : error instanceof InputError || (error?.expose && error.status >= 400 && error.status < 500)
          ? 400
          : 503;
    if (status === 503) {
      log.error("request_failed", describeUnexpectedError(error));
    }
    fail(response, status, {
      code: status === 413 ? "payload_too_large" : status === 400 ? "invalid_parameters" : "service_unavailable",
      ...(error instanceof InputError ? { message: error.message } : {}),
    });
  };
  app.use(errors);
  return app;
}
