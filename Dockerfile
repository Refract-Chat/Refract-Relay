# 1️⃣ Build stage: compile the service; the SDK comes from npm like any other dependency.
FROM node:24-slim AS build
WORKDIR /app

# Keep dependency installation cached until the manifest or lockfile changes.
COPY package.json yarn.lock ./
RUN yarn install --frozen-lockfile --non-interactive

# Compile TypeScript, then prune development tools before copying dependencies into the runtime image.
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN yarn build && \
    yarn install --frozen-lockfile --production=true --non-interactive

# The licences of the third-party code the runtime image ships.
COPY scripts/third-party-notices.mjs ./scripts/
RUN node scripts/third-party-notices.mjs . THIRD_PARTY_NOTICES.json

# 2️⃣ Runtime stage: just the compiled relay, its dependencies and the healthcheck script.
# Debian (glibc) rather than Alpine: musl's resolver drops lookups through Docker's embedded DNS
FROM node:24-slim

# curl is for the healthcheck
RUN apt-get update && \
    apt-get install -y --no-install-recommends curl && \
    rm -rf /var/lib/apt/lists/*

ENV NODE_ENV=production
WORKDIR /app

# The service uses credentials mounted at runtime and connects to its own Redis container.
COPY --from=build --chown=node:node /app/package.json ./package.json
COPY --from=build --chown=node:node /app/node_modules ./node_modules
COPY --from=build --chown=node:node /app/dist ./dist
COPY --from=build --chown=node:node /app/THIRD_PARTY_NOTICES.json ./THIRD_PARTY_NOTICES.json
COPY --chown=node:node scripts/healthcheck.sh ./scripts/healthcheck.sh

# Run the HTTP service and its readiness check without root privileges.
USER node

# A reverse proxy terminates HTTPS; the service listens on HTTP internally.
EXPOSE 8780
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["bash", "/app/scripts/healthcheck.sh"]

# Start directly under Node so Docker delivers shutdown signals to the service.
CMD ["node", "dist/index.js"]
