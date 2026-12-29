#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
AGENT_DIR="${PI_APPSEC_AGENT_DIR:-$ROOT/runs/.pi-agent}"
mkdir -p "$AGENT_DIR"
cleanup() {
  rm -f "$AGENT_DIR/auth.json" "$AGENT_DIR/models.json" "$AGENT_DIR/models-store.json"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
for file in models.json auth.json settings.json; do
  if [[ -f "$HOME/.pi/agent/$file" ]]; then
    cp "$HOME/.pi/agent/$file" "$AGENT_DIR/$file"
  fi
done
cd "$ROOT"
if ! command -v frida-mobile-mcp >/dev/null 2>&1; then
  for candidate in /usr/local/Cellar/node/*/bin/frida-mobile-mcp; do
    if [[ -x "$candidate" ]]; then
      export PATH="$(dirname "$candidate"):$PATH"
      break
    fi
  done
fi
set +e
if [[ "${1:-}" == "--live-harness" ]]; then
  shift
  export PI_MANAGED_INSTALL_ROOT="$HOME/.pi/agent/install"
  node "$ROOT/scripts/insecureshop-live.mjs" "$@"
else
  pi --agent-dir "$AGENT_DIR" --approve --session-dir "$ROOT/runs/pi-sessions" "$@"
fi
rc=$?
set -e
exit "$rc"
