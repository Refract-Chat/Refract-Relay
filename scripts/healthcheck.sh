#!/usr/bin/env bash
set -euo pipefail

# /readyz checks the relay's Redis connection. It is public, so no API key is needed here.
# curl exits nonzero for HTTP errors or a timeout, which Docker records as an unhealthy check.
curl --fail --silent --show-error --max-time 4 \
  "http://127.0.0.1:${PORT:-8780}/readyz" >/dev/null
