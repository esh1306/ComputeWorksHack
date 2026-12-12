#!/usr/bin/env bash
# One-command stage demo: real Landlock inside colima Linux, UI at http://localhost:8787
# Optional: export OPENAI_API_KEY / ANTHROPIC_API_KEY / GEMINI_API_KEY for live-LLM mode.
# Force offline deterministic mode: CANARYFORK_MODE=deterministic scripts/stage.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
# Load LLM API keys if provisioned (never echoed/logged).
if [ -f "$HOME/.config/canaryfork.env" ]; then
  set -a; . "$HOME/.config/canaryfork.env"; set +a
fi
colima status >/dev/null 2>&1 || colima start --cpu 4 --memory 4
(sleep 4 && open http://localhost:8787 2>/dev/null || true) &
CF_DOCKER_ARGS="-p 8787:8787" exec scripts/run_linux.sh python -m canaryfork.cli demo --host 0.0.0.0 --no-browser
