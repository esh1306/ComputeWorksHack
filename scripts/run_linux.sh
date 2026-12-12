#!/usr/bin/env bash
# Run a command inside Linux (colima docker) where Landlock is real, as an UNPRIVILEGED user.
#   scripts/run_linux.sh python -m pytest -q
#   CF_DOCKER_ARGS="-p 8787:8787" scripts/run_linux.sh python -m canaryfork.demo_server
# No --privileged, no --cap-add: Landlock needs neither.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${CF_IMAGE:-canaryfork-linux}"
DOCKER_BUILDKIT=0 docker build -q -t "$IMAGE" - < "$REPO/Dockerfile" >/dev/null 2>&1 || docker build -t "$IMAGE" - < "$REPO/Dockerfile"
TTY_ARGS=()
if [ -t 0 ] && [ -t 1 ]; then TTY_ARGS=(-it); fi
[ "$#" -gt 0 ] || set -- python -m canaryfork.landlock
# shellcheck disable=SC2086
exec docker run --rm ${TTY_ARGS[@]+"${TTY_ARGS[@]}"} \
  --user "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONPATH=/app \
  -e OPENAI_API_KEY -e ANTHROPIC_API_KEY -e GEMINI_API_KEY -e CANARYFORK_MODE -e CANARYFORK_PACE_MS -e CANARYFORK_LLM_MODEL -e CANARYFORK_NO_LLM -e GOOGLE_API_KEY \
  -e PYTHONDONTWRITEBYTECODE=1 -e PYTEST_ADDOPTS="-p no:cacheprovider" \
  -v "$REPO":/app -w /app ${CF_DOCKER_ARGS:-} \
  "$IMAGE" "$@"
