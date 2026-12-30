#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
AGENT_PARENT="${PI_APPSEC_AGENT_DIR:-$ROOT/runs/.pi-agent}"
mkdir -p "$AGENT_PARENT"
AGENT_DIR="$(mktemp -d "$AGENT_PARENT/run.XXXXXXXX")"
child_pid=""

cleanup() {
  rc=$?
  trap - EXIT
  if [[ -n "$child_pid" ]] && kill -0 "$child_pid" 2>/dev/null; then
    kill -TERM "$child_pid" 2>/dev/null || true
    wait "$child_pid" 2>/dev/null || true
  fi
  # AGENT_DIR is a unique directory created by this invocation. The parent and
  # every pre-existing user/temp configuration are left untouched.
  if [[ -n "$AGENT_DIR" && -d "$AGENT_DIR" && "$AGENT_DIR" == "$AGENT_PARENT"/run.* ]]; then
    rm -rf -- "$AGENT_DIR"
  fi
  exit "$rc"
}
on_signal() {
  rc=$1
  if [[ -n "$child_pid" ]] && kill -0 "$child_pid" 2>/dev/null; then
    kill -TERM "$child_pid" 2>/dev/null || true
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'on_signal 129' HUP
trap 'on_signal 130' INT
trap 'on_signal 143' TERM

for file in models.json auth.json settings.json mcp.json; do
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
run_child() {
  "$@" &
  child_pid=$!
  wait "$child_pid"
  rc=$?
  child_pid=""
  return "$rc"
}
set +e
if [[ "${1:-}" == "--live-harness" ]]; then
  shift
  export PI_MANAGED_INSTALL_ROOT="$HOME/.pi/agent/install"
  run_child node "$ROOT/scripts/insecureshop-live.mjs" "$@"
else
  run_child pi --agent-dir "$AGENT_DIR" --approve --session-dir "$ROOT/runs/pi-sessions" "$@"
fi
rc=$?
set -e
exit "$rc"
