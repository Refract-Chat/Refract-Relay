# Push relay HTTP API

The relay delivers push notifications to the Refract mobile apps through FCM (Android) and APNs (iOS) for Refract backends. A backend sends it, for each device, the device's token and a payload encrypted for that device alone. The relay checks the request, sends each push to Google or Apple, and returns a per-device result.

**The relay is blind to content.** Payloads are sealed by the backend with a secret only the device and its instance hold (AES-256-GCM, `sdk/src/pushCrypto.ts`); the device opens them itself. The relay, Google and Apple see the device id and token, the app id, the sending instance and ciphertext: never who a push is for, who sent it, its kind or its text. The relay stores no users, device registrations or payloads.

Only approved backends can send pushes. Instance administrators can [request registration and check approval](registration.md); the relay operator approves or denies requests through its CLI. Direct CLI token issuance is also supported (see [README](../README.md#issue-revoke-and-review-backend-tokens)).

Shared TypeScript types are in the SDK (`sdk/src/types/push.ts`): `IPushRelayRequest`, `IPushRelayPush`, `IPushRelayResponse`, `PUSH_RELAY_HEADERS`, `PUSH_DELIVERY_FIELDS`, and `pushRelaySigningString` in `sdk/src/pushRelay.ts`.

## Credentials

Issuing a token produces a credential file for the backend:

```json
{
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9…",
  "tokenId": "6f1c2b9e-0d4a-4c47-9a53-2f7d8e1b3c60",
  "instance": "chat.example.com",
  "issuer": "https://relay.example.org",
  "expiresAt": "2026-11-12T10:00:00.000Z",
  "requestsPerMinute": 60,
  "devicesPerMinute": 600
}
```

The token is bound to `instance` and to the backend's Ed25519 identity public key, pinned at issue time. Every request must also be signed with the matching private key, so the JWT alone is useless to anyone who copies it. Ask the relay operator for a new token before `expiresAt` and after rotating the backend's identity key.

## Signing a request

Every push/receipt request carries these headers. [Enrollment](registration.md#signed-enrollment-api) has a separate signing scope without a JWT:

| Header                   | Value                                                                  |
| ------------------------ | ---------------------------------------------------------------------- |
| `Authorization`          | `Bearer <token>`                                                       |
| `Content-Type`           | `application/json` when there is a body; uncompressed                  |
| `refract-instance`       | The credential's `instance`, exactly                                   |
| `refract-push-timestamp` | Current Unix time in seconds; must be within 5 minutes of the relay    |
| `refract-push-nonce`     | A fresh UUID (or any 16–64 characters of `A-Z a-z 0-9 _ -`), used once |
| `refract-push-signature` | Base64 Ed25519 signature of the signing string, with the backend's key |

The signing string is these lines joined by `\n`, with no trailing newline:

```text
refract-push-v1
POST                                  ← HTTP method, upper case
/api/v1/push                          ← path and query string exactly as sent
chat.example.com                      ← instance
https://relay.example.org             ← the credential's issuer
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9… ← the whole JWT
1760349806                            ← timestamp
6b0e2f4a-1c3d-4e5f-8a9b-0c1d2e3f4a5b  ← nonce
9f86d081884c7d659a2feaa0c55ad015…     ← SHA-256 hex of the raw body (empty body: e3b0c442…b855)
```

Sign the exact bytes you send, and send them unchanged. Re-serialising the JSON after signing breaks the signature. In Node, with the SDK:

```ts
import { createHash, createPrivateKey, randomUUID, sign } from "node:crypto";
import { PUSH_RELAY_HEADERS, pushRelaySigningString } from "@refract-chat/sdk";

type Credential = { token: string; instance: string; issuer: string };

async function relayRequest(
  credential: Credential,
  privateKeyPem: string,
  method: string,
  path: string,
  payload?: unknown,
) {
  const body = payload === undefined ? "" : JSON.stringify(payload);
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonce = randomUUID();
  const signed = pushRelaySigningString({
    method,
    path,
    instance: credential.instance,
    audience: credential.issuer,
    token: credential.token,
    timestamp,
    nonce,
    bodyHash: createHash("sha256").update(body).digest("hex"),
  });
  return fetch(`https://relay.example.org${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${credential.token}`,
      ...(body ? { "Content-Type": "application/json" } : {}),
      [PUSH_RELAY_HEADERS.instance]: credential.instance,
      [PUSH_RELAY_HEADERS.timestamp]: timestamp,
      [PUSH_RELAY_HEADERS.nonce]: nonce,
      [PUSH_RELAY_HEADERS.signature]: sign(null, Buffer.from(signed), createPrivateKey(privateKeyPem)).toString(
        "base64",
      ),
    },
    body: body || undefined,
  });
}
```

`src/client.ts` (`signedPushHeaders`) is the reference implementation used by the relay's own test client.

## Endpoints

| Method | Path               | Purpose                                       |
| ------ | ------------------ | --------------------------------------------- |
| POST   | `/api/v1/push`     | Send 1–50 encrypted pushes, one per device    |
| GET    | `/api/v1/push/:id` | Read a push's receipt again                   |
| GET    | `/healthz`         | Liveness; public, unsigned                    |
| GET    | `/readyz`          | Readiness (Redis reachable); public, unsigned |

### POST /api/v1/push

```json
{
  "pushes": [
    {
      "deviceId": "3f0c9a1e5b7d4c2a9e8f6b1d0c3a5e7f",
      "platform": "android",
      "applicationId": "chat.refract.app",
      "token": "<native FCM registration token>",
      "payload": "q83vEjRWeJCrze8SNFZ4kKvN7xI0Vni…"
    },
    {
      "deviceId": "8d2e4f6a0b1c3d5e7f9a1b2c3d4e5f60",
      "platform": "ios",
      "applicationId": "chat.refract.app",
      "token": "<hex APNs device token>",
      "apnsEnvironment": "production",
      "payload": "Wm9vbSB6b29tIHRoZSBjaXBoZXJ0ZXh0…"
    }
  ]
}
```

| Field                      | Rules                                                                                                                   |
| -------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `pushes`                   | 1–50; no `deviceId` or token repeated in one request. Pushes for different users go in one request                      |
| `pushes[].deviceId`        | 16–64 characters of `A-Z a-z 0-9 _ -`; your own id, echoed in results                                                   |
| `pushes[].platform`        | `android` or `ios`                                                                                                      |
| `pushes[].applicationId`   | Package/bundle id in the relay's `PUSH_ALLOWED_APPLICATION_IDS` (`chat.refract.app`, `chat.refract.app.dev` by default) |
| `pushes[].token`           | The native FCM or APNs token, not an Expo push token. APNs tokens are hex                                               |
| `pushes[].apnsEnvironment` | Optional, iOS: `sandbox` or `production`; defaults to the relay's setting                                               |
| `pushes[].payload`         | The device's ciphertext: unpadded base64url, at most 3800 characters. Opaque to the relay                               |

Other fields are ignored and never forwarded. Each delivered message must fit Apple's and Google's 4096-byte limit; the SDK keeps sealed payloads under it. The whole body is limited to 256 KB.

What a device receives:

- **FCM**: a data-only, high-priority message, `data: { payload, instance }`. With no title or text, the app's notification library shows nothing itself and hands it to the app, which opens it and shows the notification.
- **APNs**: an alert push, `{ "aps": { "alert": { "body": "New notification" }, "mutable-content": 1, "sound": "default" }, "payload": "…", "instance": "…" }`. The app's notification service extension replaces the placeholder with the opened notification before iOS shows it.

`instance` is the sending instance as the relay authenticated it, from the credential, never from the request body. Every push is kept by Google or Apple for up to an hour while a device is offline; the app shows a call that arrives late as missed.

The relay sends synchronously and answers when every target has a result:

```json
{
  "success": true,
  "receipt": {
    "id": "0b7c3f8e-5a1d-4e2b-9c6f-7d8e9f0a1b2c",
    "status": "complete",
    "createdAt": "2026-10-13T10:03:26.100Z",
    "completedAt": "2026-10-13T10:03:26.480Z",
    "acceptedCount": 1,
    "failedCount": 1,
    "results": [
      {
        "deviceId": "3f0c9a1e5b7d4c2a9e8f6b1d0c3a5e7f",
        "platform": "android",
        "status": "accepted",
        "providerId": "projects/…/messages/…"
      },
      {
        "deviceId": "8d2e4f6a0b1c3d5e7f9a1b2c3d4e5f60",
        "platform": "ios",
        "status": "failed",
        "error": { "code": "Unregistered", "retryable": false, "tokenInvalid": true }
      }
    ]
  },
  "receiptStored": true
}
```

HTTP 200 does not mean every device was reached: check each result.

- `tokenInvalid: true`: the provider says the token is dead. Delete that device registration.
- `retryable: true`: a temporary provider failure (`fcm_unavailable`, `apns_timeout`, `messaging/server-unavailable`, …). You may retry that target in a new request.
- `accepted` means Google or Apple took the message, not that the phone displayed it.
- `receiptStored: false`: the providers answered but the relay couldn't save the receipt. The results in this response are still correct; don't resend.

Results keep the order of `pushes`. Receipts never contain device tokens or payloads.

### GET /api/v1/push/:id

Signed like any other request, with an empty body. Returns the same `{ success, receipt, receiptStored: true }` shape. Receipts are kept for a day by default (`PUSH_RECEIPT_TTL_SECONDS`). Each instance can only read its own receipts. A receipt still `sending` is in progress, or the relay stopped part-way through.

### GET /healthz, GET /readyz

`/healthz` returns `{ "success": true }` while the process runs. `/readyz` also checks Redis and reports configured providers, `{ "success": true, "providers": { "fcm": true, "apns": false } }`, or 503 `redis_unavailable`.

## Errors

Refusals are `{ "success": false, "error": { "code": "…", "message": "…" } }`. Only `invalid_parameters` carries a `message`.

| Status | Code                                       | Meaning                                                                                                                        | What to do                            |
| ------ | ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------- |
| 400    | `invalid_parameters`                       | The body or a field breaks the rules above; `message` says which                                                               | Fix the request                       |
| 401    | `unauthorized`                             | No `Authorization: Bearer` header                                                                                              | Send the token                        |
| 401    | `invalid_token`                            | JWT is malformed, expired, revoked, or for another relay                                                                       | Ask the operator for a new token      |
| 401    | `invalid_signature`                        | Signing headers missing or malformed, wrong `refract-instance`, clock more than 5 minutes off, or the signature doesn't verify | Check the clock, key and signed bytes |
| 401    | `replayed_request`                         | This nonce was already used                                                                                                    | Sign again with a new nonce           |
| 404    | `not_found`                                | Unknown path, or a receipt that expired or belongs to another instance                                                         |                                       |
| 413    | `payload_too_large`                        | Body over 256 KB                                                                                                               | Send fewer pushes per request         |
| 429    | `rate_limited`                             | The token's requests-per-minute or devices-per-minute quota is used up                                                         | Wait for `Retry-After` seconds        |
| 503    | `provider_not_configured`                  | A target's platform has no provider on this relay                                                                              | Tell the operator; don't retry        |
| 503    | `redis_unavailable`, `service_unavailable` | The relay's storage is unavailable                                                                                             | Retry with backoff                    |

Every refusal above happens before anything is sent, so retrying it cannot duplicate a notification. If the connection drops before a response arrives, some pushes may already have been sent. There is no idempotency key, so prefer dropping that notification over resending it.

## Quotas

Each token has its own quotas, set when it was issued: requests per minute (60 by default) and target devices per minute (600). Every correctly signed request counts toward the first, even one refused afterwards. Each valid request also counts its pushes toward the second. Windows last 60 seconds from the first request in them. Quotas aren't shared between tokens, even for the same instance.
