# Instance registration and approval

In **Instance management → Config → Mobile push relay**, choose **Register for pushes**. No public-key export or copying tokens is needed. The backend signs enrollment with its persistent Ed25519 identity and publishes the public half at `/.well-known/refract-push.json`, including when federation is disabled.

Review requests on the relay, from its directory:

```sh
docker compose exec relay yarn list_requests

docker compose exec relay yarn approve_request REQUEST_UUID --days 180 --requests-per-minute 60 --devices-per-minute 600

docker compose exec relay yarn deny_request REQUEST_UUID --reason "Contact the relay operator to confirm your instance."
```

`list_requests` shows newest first, including instance, key fingerprint, requesting address, status, decision, expiry and quotas (default limit 200; `--limit` accepts 1–10000). Approval defaults to 180 days and supports 1–365. Request and target-device quotas each accept 1–100000 per minute. Before approval the CLI fetches the instance's public key over HTTPS and requires an exact match. Discovery rejects redirects, private/reserved DNS answers and oversized responses, and pins the checked address for the connection. An operator may use `--public-key-file` for an offline instance after independently verifying that key belongs to it.

After approval, choose **Check status** on the instance. The relay issues one grant, and returns the same JWT only to requests signed by that instance until it acknowledges receipt. The backend first saves and syncs a mode-0600 file, then acknowledges. A dropped claim or acknowledgement can be retried without issuing another token. Subsequent checks return metadata only. JWTs are reconstructed from grant metadata during claim retries and are never stored in relay Redis or printed by the approval command.

The backend's `PUSH_RELAY_URL` selects the relay by its HTTPS origin, e.g. `https://relay.example.org`. Development allows loopback HTTP. It saves `push-relay.json` beside `federation.privateKeyPath`. **Keep both files on persistent storage**, for example `/data/federation/` in the production backend. Credentials never appear in the admin API or browser; the page shows their saved status, expiry and limits. File permissions protect the JWT at rest, and using it still requires the matching private identity key.

An active, denied, expired or revoked registration can request new approval. A renewal's approval atomically replaces and revokes the previous enrollment grant for the instance, preventing additional quota from accumulated registrations. Denying a renewal leaves the previous grant in place. Use `revoke_token TOKEN_UUID` to revoke approved/active access immediately. Check status to see revocation. Losing an acknowledged credential requires new approval; the relay does not reveal it again.

Pending requests and denials remain for 30 days; approved records remain until 30 days after token expiry. Duplicate pending requests for the same instance/key return the existing request. Unapproved submissions are limited to five per client IP and thirty globally per minute; enrollment/status requests share a sixty-per-IP minute limit. These limits use the configured trusted-proxy rules. Enrollment does not fetch caller-supplied URLs; HTTPS identity verification happens when the operator approves.

## Signed enrollment API

These endpoints use `pushRelayRegistrationSigningString` from the SDK, with the same `PUSH_RELAY_HEADERS` as push requests. The separate `refract-push-registration-v1` signing scope covers method, exact path/query, instance, relay issuer, an empty JWT field, timestamp, nonce and SHA-256 body hash. Timestamps allow five minutes of skew; nonces are accepted once for 601 seconds. POST bodies are uncompressed `application/json`, at most 8 KB. Responses are `Cache-Control: no-store`.

| Endpoint                               | Purpose                                                                                                                                        |
| -------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `POST /api/v1/registrations`           | Submit `{ id: UUID, instance: FQDN, publicKey: base64-SPKI }`. Proof is verified against that public key. Returns `{ success, registration }`. |
| `GET /api/v1/registrations/:id`        | Read status with a signature from the request's pinned key. No credential is returned.                                                         |
| `POST /api/v1/registrations/:id/claim` | Return `{ success, registration, credential }` for an approved request until acknowledgement; retries return the same JWT.                     |
| `POST /api/v1/registrations/:id/ack`   | Confirm `{ tokenId }` after saving; changes `approved` to `active`. Repeating an acknowledgement is safe.                                      |

Registration statuses are `pending`, `approved`, `active`, `denied`, `expired` and `revoked`. Signing requests cannot approve them. The relay's existing signed push endpoints still require a valid JWT and the private identity signature. The backend admin API provides ADMIN-only `GET /admin/push-relay`, `POST /admin/push-relay/register` and `POST /admin/push-relay/check`; it returns metadata without JWTs.

Once active, the backend sends pushes with the credential: see the [HTTP API](api.md).
