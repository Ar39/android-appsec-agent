#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
AGENT_DIR="$ROOT/runs/.pi-agent"
mkdir -p "$AGENT_DIR"
trap 'rm -f "$AGENT_DIR/auth.json" "$AGENT_DIR/models.json" "$AGENT_DIR/models-store.json"' EXIT
for file in models.json auth.json settings.json; do
  if [[ -f "$HOME/.pi/agent/$file" ]]; then
    cp "$HOME/.pi/agent/$file" "$AGENT_DIR/$file"
  fi
done
cd "$ROOT"
if [[ "${1:-}" == "--live-harness" ]]; then
  shift
  export PI_MANAGED_INSTALL_ROOT="$HOME/.pi/agent/install"
  exec node "$ROOT/scripts/insecureshop-live.mjs" "$@"
fi
exec pi --agent-dir "$AGENT_DIR" --approve --session-dir "$ROOT/runs/pi-sessions" "$@"
