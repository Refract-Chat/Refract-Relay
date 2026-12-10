# Refract.Chat push relay

A standalone Express service that delivers Refract.Chat push notifications, with its own Redis and direct FCM/APNs delivery. Trusted backend instances receive an expiring JWT from the relay and sign every request with their Ed25519 identity key. Device registration and notification preferences remain in the main backend.

The relay is blind to what it carries: each push is a device token and a payload the backend encrypted for that device alone, so the relay, Google and Apple never see who a push is for, who sent it or what it says.

The Docker image contains the compiled service and CLI, production dependencies, and a Bash/curl readiness check. Sending is synchronous; Redis stores token grants, per-token quotas and usage, replay nonces and short-lived receipts.

**Calling the relay from a backend:** see [docs/api.md](docs/api.md) for credentials, request signing, endpoints and error codes.

## Configuration and Docker

Everything the relay needs to run is in this directory, for development and production alike. Copy `.env.example` to `.env`, set `RELAY_ISSUER` to the relay's public URL, generate `JWT_SECRET` with `openssl rand -hex 32`, then configure the provider credentials you want to use. Keep an existing `.env` when updating.

| Variable                                       | Purpose                                                                                                                                         |
| ---------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `DOCKER_TAG`                                   | Registry version/channel, as in the main backend: `latest`, `develop`, or a release version                                                     |
| `REDIS_URL`                                    | Dedicated relay Redis; production Compose supplies `redis://relay_redis:6379/0`                                                                 |
| `RELAY_ISSUER`                                 | Required. The relay's public URL origin, e.g. `https://relay.example.org`: JWT issuer/audience and request-signing target                       |
| `JWT_SECRET`                                   | Relay-only random signing secret, at least 32 characters; keep stable across deployments                                                        |
| `RELAY_TOKEN_DAYS`                             | Default client token lifetime: 30 days, maximum 365                                                                                             |
| `RELAY_REQUESTS_PER_MINUTE`                    | Default quota per issued token: 60 authenticated API requests per minute                                                                        |
| `RELAY_DEVICES_PER_MINUTE`                     | Default quota per issued token: 600 target devices per minute                                                                                   |
| `PUSH_ALLOWED_APPLICATION_IDS`                 | Allowed Android packages/iOS bundle ids; defaults to release and dev Refract apps                                                               |
| `PUSH_RECEIPT_TTL_SECONDS`                     | Receipt retention: one day by default, at most one week                                                                                         |
| `TRUST_PROXY`, `TRUST_PROXY_IPS`               | As in the backend: `true` plus the reverse proxy's address or CIDR range (default `127.0.0.1,::1`) to take client IPs from its forwarded header |
| `TRUST_PROXY_HEADER`                           | Header read first from a trusted proxy, then `X-Forwarded-For`/`X-Real-IP`; default `X-Forwarded-For`                                           |
| `FCM_ENABLED`                                  | Set `true` to enable Android delivery                                                                                                           |
| `GOOGLE_APPLICATION_CREDENTIALS`               | Path to a Firebase service-account JSON key; required with FCM and checked at startup                                                           |
| `FCM_PROJECT_ID`                               | Optional; must match the key's `project_id`                                                                                                     |
| `APNS_KEY_FILE`, `APNS_KEY_ID`, `APNS_TEAM_ID` | Apple `.p8` key file and its key/team identifiers; set all three together                                                                       |
| `APNS_DEFAULT_ENVIRONMENT`                     | `production` by default, or `sandbox`; each iOS target can override it                                                                          |
| `LOG_LEVEL`                                    | `debug`, `info`, `warn` or `error`; `info` when `NODE_ENV=production`, otherwise `debug`                                                        |

JWT signing uses `JWT_SECRET` from `.env`; client grants, pinned public keys, quotas, usage and replay state live in Redis. Preserve both so issued clients keep working; changing the secret or `RELAY_ISSUER` invalidates their JWTs.

### Development

`docker-compose.dev.yaml` runs only the relay's own Redis on host port 6670. Like the backend's dev Redis, it mounts nothing from the host, so its data stays with the container. The relay itself runs on the host with `yarn start` (see [Development checks](#development-checks)), reading `.env`; use local file paths for provider keys there.

```sh
# From this directory. Edit .env before starting.
cp .env.example .env

docker compose -f docker-compose.dev.yaml up -d
yarn start
```

### Production

`docker-compose.yaml` runs the published image (`ghcr.io/refract-chat/refract-relay:${DOCKER_TAG}`) and its Redis on a private network, publishing neither port. HTTPS routing belongs in `docker-compose.override.yaml`, which Compose reads automatically; the example uses Traefik for `relay.example.org`. Redis persists to `data/redis/` and `credentials/` is bound read-only at `/run/secrets` for provider keys.

```sh
# From this directory. Fill in .env and the override's host name before starting.
cp .env.example .env
cp docker-compose.override.example.yaml docker-compose.override.yaml
mkdir -p credentials   # the Firebase service-account JSON and APNs .p8 key go here

docker compose pull && docker compose up -d
docker compose down
```

This runs the image CI publishes. To try a local change instead, `docker compose up -d --build` builds it from your checkout.

GitHub Actions checks every pull request (`.github/workflows/ci.yml`) and scans it for vulnerabilities (`security.yml`). A merge into `develop` publishes `:develop` once the checks pass. A GitHub Release tagged `vX.Y.Z` on `main` publishes `:X.Y.Z`, smoke-tests it, then moves `:X.Y` and `:latest` to it (`release.yml`). The HTTPS proxy connects to `relay:8780` and must retain the authorization/signature headers, path and query string, and exact body bytes. `/api/v1` is intended for backend clients; mobile devices register with their chat backend.

`/healthz` checks process liveness. `/readyz` checks Redis and reports which providers are configured. `scripts/healthcheck.sh` uses curl with a four-second timeout; Docker runs it under Bash as the unprivileged `node` user. Provider configuration does not itself prove delivery credentials work.

### Exposing it to the internet

Only `/healthz`, `/readyz` and the signed `/api/v1` routes are served. Enrollment uses the instance's Ed25519 signature before a JWT exists; delivery requires both an approved relay JWT and the pinned identity signature. Publishing the HTTP port does not approve instances.

- Terminate HTTPS at the proxy and keep Redis on the relay's private network; the production stack publishes neither port.
- Set `TRUST_PROXY=true` and `TRUST_PROXY_IPS` to the proxy's address or network (for Traefik, the `traefik-net` subnet from `docker network inspect traefik-net`), as for the backend. Otherwise every request appears to come from the proxy, and the relay logs `forwarded_ip_ignored` once for it. Nothing else on that network should be able to reach the relay directly, since anything trusted can claim any client address.
- The relay drops connections that take more than 10 seconds to send headers or 30 seconds to send a request.

### Startup checks and logs

The relay refuses to start (`startup_failed`, naming the setting) on invalid configuration, including an enabled provider whose key file is missing, unreadable or the wrong kind of file. It does not contact Google or Apple at startup, so a revoked key still shows up only when a send fails.

Logs are one line per event: time, level, event name, then `key=value` fields (nested settings as `fcm.projectId=…`). Warnings and errors go to stderr, the rest to stdout; the level is coloured in a terminal unless `NO_COLOR` is set. The `key=value` form also parses as logfmt for log collectors.

```text
2026-01-01T12:00:00.000Z WARN  fcm_send_failed deviceId=… applicationId=chat.refract.app tokenHash=0a1b2c3d4e5f code=messaging/invalid-argument httpStatus=400 fields=message.android.restricted_package_name message="Invalid restricted package name"
```

Events:

- Startup: `config_loaded` (the validated settings, without secret values), `fcm_configured`/`apns_configured`, `redis_ready`, `listening`.
- Every request: `http_request` with method, path, status, duration, client IP, the client's instance and token id, and the error code it returned. `/healthz` and `/readyz` log only at debug.
- Client IPs: `forwarded_ip_ignored` when a peer outside `TRUST_PROXY_IPS` sends a forwarded header (once per peer), and `usage_record_failed` if Redis couldn't save a token's usage.
- Pushes: `push_complete` with accepted/failed counts, `push_result` for each failed target (accepted targets at debug), and `fcm_send_failed`/`apns_send_failed` with the provider's error code, HTTP status and any rejected FCM field names.

Devices appear as `deviceId` and `tokenHash` (a SHA-256 prefix), never as raw tokens, and notification text is never logged. At `debug`, which is the default outside production, `fcm_send_failed` also includes FCM's error message and field descriptions with the device token redacted; FCM can echo request values there, so don't run production at debug.

## Firebase and APNs credentials

In the same Firebase project as the mobile app, open **Project settings → Service accounts → Firebase Admin SDK → Generate new private key**. Save the downloaded JSON as `credentials/firebase-service-account.json`, then set:

```dotenv
FCM_ENABLED=true
GOOGLE_APPLICATION_CREDENTIALS=/run/secrets/firebase-service-account.json
```

Production binds `credentials/` read-only at `/run/secrets`; ensure its files are readable by the container's `node` user (UID 1000). For host development, keep keys in the same ignored `credentials/` directory and use the file's local path, e.g. `GOOGLE_APPLICATION_CREDENTIALS=credentials/firebase-service-account.json`. The mobile `google-services.json` stays in the app; the service-account key is a separate private server credential. See [Firebase Admin setup](https://firebase.google.com/docs/admin/setup).

For iOS, mount the Apple APNs `.p8` file and set the three `APNS_*` signing-key variables. The device's `applicationId` supplies the APNs topic. Use the environment matching the signed app's entitlement: Xcode development normally uses sandbox, while Ad Hoc/TestFlight/store builds use production. The `.dev` bundle suffix does not select this environment. See [Apple's APNs authentication](https://developer.apple.com/documentation/usernotifications/establishing-a-token-based-connection-to-apns).

## Issue, revoke and review backend tokens

**Instance registration:** admins can request approval and retrieve credentials from the instance settings page. Relay operators use `list_requests`, `approve_request` and `deny_request`. See [registration and approval](docs/registration.md) for the production commands, private storage and renewal workflow.

Token administration uses the relay's compiled Node CLI, like the backend's admin CLI. Run it where the relay's env and Redis are: inside the production container, or on the host in development. Approval remains an operator action; instances cannot choose their quotas or token lifetime.

```sh
# Production, from this directory. Replace chat.example.com with the backend's configured instance FQDN.
docker compose exec relay yarn issue_token chat.example.com
```

`yarn list_tokens` and `yarn revoke_token TOKEN_UUID` run the same way.

By default, issuance fetches `https://INSTANCE_FQDN/.well-known/refract-push.json` (falling back to the federation well-known endpoint for older instances), checks that `base_url` matches, and pins its Ed25519 `public_key`. The JWT binds that instance, key fingerprint, unique token id, issuer/audience and expiry. Redis holds the matching grant and quota. Keys are not fetched or accepted from request headers at send time. Reissue tokens when a backend rotates its identity key.

For a local backend without HTTPS discovery, export its public key and supply it explicitly. In development the CLI runs on the host and reads `.env`:

```sh
openssl pkey -in /path/to/backend/.data/federation/instance-ed25519.pem -pubout \
  -out credentials/backend-public.pem

yarn build
yarn issue_token dev.example.test:8778 \
  --public-key-file credentials/backend-public.pem \
  --requests-per-minute 30 --devices-per-minute 100 --days 7 \
  --out credentials/dev-client.json
```

The private identity key path comes from the backend's `federation.privateKeyPath`; the example uses its default. The JWT FQDN must match the host/port of the mobile app's selected instance. The relay receives only the public key. Keep the backend private key on the backend/test-client machine.

Without `--out`, issuance prints the credential JSON, including its JWT, for the operator. With `--out`, it creates a mode-0600 file without overwriting an existing file or printing the JWT. Each token has its own request and device quota; use multiple grants only intentionally. `--days` accepts 1–365 and quota options accept 1–100000.

Revocation removes the Redis grant immediately. Expired tokens are rejected and their grants expire automatically. The relay signs and verifies JWTs with HS256 using its env secret. That secret stays on the relay; clients receive only their issued JWT and use their existing Ed25519 backend identity key to sign requests.

`list_tokens` prints each active grant (instance, expiry, quotas) with its usage. That covers first and last use, the last client IP, request/refused/target/accepted counts, and the 20 most recent client addresses. Any request presenting a valid JWT is recorded, including ones then refused for a bad signature, replay or quota. Refusals from unfamiliar addresses suggest a leaked JWT: revoke it and issue a new one. Usage expires with the token; a revoked token stays listed as `revoked` until its original expiry. Client IPs follow the `TRUST_PROXY` settings and also appear on each `http_request` log line.

## HTTP API

[docs/api.md](docs/api.md) documents credentials, request signing, payload rules, responses and error codes. In short, `POST /api/v1/push` sends 1–50 encrypted pushes, one per device, and returns a result for each. `GET /api/v1/push/:id` reads a receipt again. Both need the relay-issued JWT plus an Ed25519 signature from the backend key pinned to it. The SDK's `pushRelaySigningString` defines the signed string, so a backend can sign it with its existing `FederationKeys.sign`.

The relay verifies the JWT, its active Redis grant, the signature against the pinned key, and the timestamp before accepting the nonce once. It then checks the per-token request quota. Validated push batches also consume the device quota before delivery. Counters use an atomic Redis Lua operation, in 60-second windows beginning with the first charge. Receipt lookup is restricted to the token's instance, including after a replacement token is issued. The HTTPS proxy must pass the path, query string, headers and body bytes through unchanged.

## Send a local test notification

The simplest end-to-end test is the backend's own: **Send test** beside a phone in the web's Settings → Notifications, or **Send a test notification** in the app. It is encrypted for that phone like any other push.

To check provider credentials from the relay side, write the device's registration to `credentials/device.json`:

```json
{
  "platform": "android",
  "applicationId": "chat.refract.app",
  "token": "NATIVE_FCM_TOKEN"
}
```

For iOS use `platform: "ios"`, the native hex APNs token, and optionally `apnsEnvironment: "sandbox"`. `deviceId` is optional; the CLI makes one. After issuing the DEV client credentials above:

```sh
yarn build

yarn test:push \
  --client-file credentials/dev-client.json \
  --private-key-file /path/to/backend/.data/federation/instance-ed25519.pem \
  --device-file credentials/device.json \
  --url http://127.0.0.1:8780
```

Without a key the payload is opaque to the device too: Google or Apple accepting it proves the credentials, iOS shows the "New notification" placeholder and Android shows nothing. With `--key` set to the device's encryption key (and `--user-id` and `--instance-url` for the account signed in on it) it sends a readable test notification. Add `--dry-run` to validate and sign without sending.

The script sends through the normal authenticated HTTP surface and prints the receipt. It exits nonzero for an HTTP refusal or any failed target. It needs the client credential, backend identity key and device file, and can run without the relay's `JWT_SECRET` or access to Redis. The phone's token and backend private key are read from files and omitted from test output.

## What devices receive

The relay sets Refract's category/channel and uses visible alerts through FCM/APNs directly. FCM `data.body` contains JSON routing data for the installed Expo receiver; APNs carries it as top-level custom data. Calls expire after 60 seconds and messages after one hour. There is no Expo push service involved. See [direct FCM/APNs delivery](https://docs.expo.dev/push-notifications/sending-notifications-custom/). Raw tokens and notification contents are omitted from receipts and logs.

Redis must save a `sending` receipt before any provider call. If final persistence fails, the response still returns provider results with `receiptStored: false`. A crash may leave a `sending` receipt until TTL expiry. There is no queue, delivery callback or idempotency guarantee in this MVP; do not blindly resend accepted targets after an uncertain timeout.

## Development checks

```sh
yarn install --frozen-lockfile
yarn start
yarn ready
TEST_REDIS_URL=redis://127.0.0.1:<test-port>/0 yarn test:redis
```

`yarn start` runs the TypeScript source and restarts when it changes, like the backend's; after editing `.env`, press Enter in its terminal to restart it. `yarn start:prod` runs the compiled `dist/` build instead (run `yarn build` first); the Docker image runs that build directly. The relay's host development Redis URL defaults to `redis://127.0.0.1:6670/0`; use a dedicated Redis for it. The push contract (request shapes, headers, signing strings, payload encryption) comes from [`@refract-chat/sdk`](https://www.npmjs.com/package/@refract-chat/sdk), pinned to an exact version in `package.json`: to pick up a contract change, publish it from the Refract.Chat repository first, then bump the pin and run `yarn install`. `test:redis` needs a built CLI (`yarn build`) and isolated Redis. Tests exercise signatures, JWT validation/revocation, cross-instance access, replay prevention, independent quotas, atomic counters, proxy trust and usage records, and the compiled CLI. Providers are mocked and APNs uses a local HTTP/2 server; tests never contact a real phone. Redis tests delete only their own random keys and never flush a database.

## Licence

The relay is free software under the [GNU Affero General Public License v3.0 or later](LICENSE).
