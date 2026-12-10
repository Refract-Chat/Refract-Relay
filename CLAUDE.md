# CLAUDE.md

[Refract-Relay](https://github.com/Refract-Chat/Refract-Relay) is the push relay for Refract.Chat: a standalone Express service with its own Redis that forwards mobile notifications to FCM and APNs. Refract.Chat backends register with a relay and send pushes through it. Each relay names its own public origin in `RELAY_ISSUER`, which has no default; docs and examples use `https://relay.example.org`. Licensed AGPL-3.0-or-later.

The relay is blind to what it carries: each push is a device token and a payload the backend encrypted for that device alone. Keep it that way. Never log or store device tokens, keys, JWTs or payloads beyond what delivery needs (`src/providers/fcm.ts` redacts the token even from debug output), and keep credentials out of git and the Docker build context (`.gitignore`, `.dockerignore`).

This repository is public. Link only to public resources (this repository, the SDK on npm, provider documentation), never to the main Refract.Chat repository or other internal hosts, and use `example.org`, `example.com` or `.test` hosts in docs, examples and tests.

## The contract lives in the SDK

- The wire contract (request and response shapes, `PUSH_RELAY_HEADERS`, the signing strings, payload encryption, instance-domain checks) comes from [`@refract-chat/sdk`](https://www.npmjs.com/package/@refract-chat/sdk) on npm, pinned to an exact version in `package.json`. Import it from there; never redefine those shapes or helpers here.
- A contract change goes into the SDK in the Refract.Chat repository first. Once it is published, bump the pin here and run `yarn install`.
- One relay serves instances running many backend versions. Changes must stay compatible with backends already deployed: add optional fields, don't remove or rename what they send.

## Commands

Yarn Classic, Node 22 or later (CI uses 26).

- `yarn start`: run the TypeScript source with watch; reads `.env`. Dev Redis: `docker compose -f docker-compose.dev.yaml up -d` (host port 6670).
- `yarn check:ts`, `yarn test` (unit tests, providers mocked), `yarn build` (tsc → `dist/`).
- `yarn test:redis`: integration tests. Needs `yarn build` first (they run the compiled CLI) and `TEST_REDIS_URL` set to an isolated Redis; they delete only their own keys.
- `yarn ready` runs `format:write`, then type checks, tests and the build: **it modifies files**. `yarn ready:full` adds `test:redis` (default `redis://127.0.0.1:6670/1`, the dev Redis's database 1).
- Operator CLI (`dist/cli.js`): `issue_token`, `revoke_token`, `list_tokens`, `list_requests`, `approve_request`, `deny_request`, `test:push`. See `README.md`.

## Code style

Prettier: double quotes, semicolons, trailing commas, `printWidth: 120`, 2-space indent. ESM: relative imports use `.js` extensions. Comments explain _why_; match the surrounding density.

## Layout

- `src/index.ts` starts the HTTP service (`src/app.ts`); `src/cli.ts` is the operator CLI.
- `src/auth.ts` checks JWTs and request signatures; `src/accessStore.ts`, `src/registrationStore.ts` and `src/store.ts` hold grants, quotas, replay state, registrations and receipts in Redis.
- `src/providers/` delivers to FCM and APNs.
- Docs: `README.md` (configuration, Docker, operating the CLI), `docs/api.md` (the HTTP API backends call), `docs/registration.md` (how instances request access).

## CI and releases

GitHub Actions (`.github/workflows/`). Branch flow: feature branch → PR → `develop` → PR → `main` → GitHub Release with tag `vX.Y.Z`.

- `ci.yml`: format and type checks, unit tests (including `scripts/release.test.mjs`) and the Redis integration tests, on every pull request. The publishing workflows call it, so nothing is pushed until it passes.
- `develop.yml`: a push to `develop` publishes `ghcr.io/refract-chat/refract-relay:develop`, unversioned, for testing.
- `release.yml`: a `vX.Y.Z` tag (checked by `scripts/release.sh`: on `main`, newer than every release) builds `:X.Y.Z`, smoke-tests it, then points `:X.Y` and `:latest` at it and adds the image to the GitHub Release's notes. The version comes from the tag, not `package.json`.
- `security.yml`: CodeQL, OSV-Scanner and Trivy into code scanning, for PRs into and pushes to `main`/`develop`, weekly and on demand. Accepted Trivy findings, with reasons, go in `.trivyignore.yaml`.
- Actions are pinned to commit SHAs with the version in a comment; Dependabot (`.github/dependabot.yml`) bumps them.
- The Docker build context is this repository; the image is built only from what `.dockerignore` allows.
