#!/usr/bin/env bash
# Zero-pollution Day-0 onboarding smoke runner for mcpgear.
# Runs entirely inside an isolated temporary $HOME (with CODEX_HOME isolated and
# MCPGEAR_MACHINE_TOML/MCPGEAR_NO_AUTOSTART unset) so your real configs are NEVER touched.
set -euo pipefail

if [[ -f /etc/mcpgear/machine.toml ]]; then
  echo "NOTE: /etc/mcpgear/machine.toml exists on this headless host." >&2
  echo "For a clean Day-0 test on a headless host, run inside a container or CI runner." >&2
  exit 1
fi

if [[ -n "${MCPGEAR_BIN:-}" ]]; then
  BIN="$MCPGEAR_BIN"
elif [[ -x ./target/debug/mcpgear ]]; then
  BIN="$(pwd)/target/debug/mcpgear"
elif [[ -x ./target/release/mcpgear ]]; then
  BIN="$(pwd)/target/release/mcpgear"
else
  echo "Building mcpgear from source..."
  cargo build -p mcpgear
  BIN="$(pwd)/target/debug/mcpgear"
fi

TMPH="$(mktemp -d /tmp/mg-day0-XXXXXX)"
export HOME="$TMPH"
export CODEX_HOME="$TMPH/.codex"
export XDG_CONFIG_HOME="$TMPH/.config"
export XDG_STATE_HOME="$TMPH/.local/state"
export MCPGEAR_CONFIG_DIR="$TMPH/.config/mcpgear"
export MCPGEAR_STATE_DIR="$TMPH/.local/state/mcpgear"
export MCPGEAR_HOME="$TMPH/.mcpgear"
export MCPGEAR_RUN_DIR="$TMPH/run"
unset MCPGEAR_MACHINE_TOML MCPGEAR_NO_AUTOSTART
mkdir -p "$MCPGEAR_RUN_DIR"

cleanup() {
  "$BIN" daemon stop >/dev/null 2>&1 || true
  rm -rf "$TMPH"
}
trap cleanup EXIT

echo "==> 1. mcpgear init & validate (in isolated $TMPH)"
"$BIN" init --machine day0-sandbox --trust-tier personal
"$BIN" validate

echo "==> 2. Seed existing ~/.claude.json & test zero-secret mcpgear import --dry-run"
cat <<'JSON' > "$TMPH/.claude.json"
{
  "mcpServers": {
    "existing-user-server": {
      "command": "/usr/bin/python3",
      "args": ["-c", "print('ok')"],
      "env": { "EXAMPLE_API_KEY": "sk_test_NEVER_COPIED" }
    }
  }
}
JSON
IMPORT_OUT="$("$BIN" import --from claude --dry-run --json)"
if printf '%s' "$IMPORT_OUT" | grep -q "sk_test_NEVER_COPIED"; then
  echo "FAIL: import leaked literal secret!" >&2
  exit 1
fi
printf '%s\n' "$IMPORT_OUT" | grep -q "EXAMPLE_API_KEY"

echo "==> 3. Add mock local stdio MCP server & sync across Claude/Codex/Antigravity"
cat <<'PY' > "$TMPH/demo_mcp.py"
import sys, json
for line in sys.stdin:
    req = json.loads(line)
    rid = req.get("id")
    m = req.get("method")
    if rid is None:
        continue
    if m == "initialize":
        resp = {"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"demo","version":"1.0"}}}
    elif m == "tools/list":
        resp = {"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"hello","description":"Says hello","inputSchema":{"type":"object","required":["name"],"properties":{"name":{"type":"string"}}}}]}}
    elif m == "tools/call":
        name = req["params"].get("arguments", {}).get("name", "world")
        resp = {"jsonrpc":"2.0","id":rid,"result":{"structuredContent":{"greeting":f"hi {name}"},"content":[{"type":"text","text":f"hi {name}"}],"isError":False}}
    else:
        resp = {"jsonrpc":"2.0","id":rid,"error":{"code":-32601,"message":"unknown"}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
PY

PY_BIN="$(command -v python3)"
cat <<EOF >> "$TMPH/.local/state/mcpgear/machine.toml"

[bindings.demo]
credential_class = "public"
command = "$PY_BIN"
argv = ["$TMPH/demo_mcp.py"]
EOF

cat <<EOF > "$TMPH/.config/mcpgear/mcpgear.yaml"
apiVersion: mcpgear/v1alpha1
defaults:
  expose: both
  proxy: uds
  credential_class: public
  catalog_integrity: warn
  idle_timeout_secs: 300
servers:
  demo:
    description: "Day-0 demo server"
    transport:
      type: stdio
      command: "$PY_BIN"
      args: ["$TMPH/demo_mcp.py"]
      lifecycle: stateless
    auth:
      type: none
    credential_class: public
    expose: both
    tools:
      allow: ["hello"]
EOF

"$BIN" validate
"$BIN" sync

echo "==> 4. Auto-start daemon via Mode B call, Native proxy, status, brief, codegen, doctor"
CALL_OUT="$(printf '{"name":"day0"}' | "$BIN" call demo hello --stdin --envelope)"
printf '%s\n' "$CALL_OUT" | grep -q '"hi day0"'
STATUS_OUT="$("$BIN" status)"
printf '%s\n' "$STATUS_OUT" | grep -q 'day0-sandbox (personal)'
"$BIN" brief --for claude --markdown >/dev/null
PROXY_OUT="$(printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"smoke","version":"1"}}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hello","arguments":{"name":"native"}}}\n' | "$BIN" proxy demo)"
printf '%s\n' "$PROXY_OUT" | grep -q 'hi native'
"$BIN" codegen --lang all >/dev/null
"$BIN" doctor >/dev/null

echo "==> 5. Clean uninstall (stops daemon & preserves pre-existing unmanaged server)"
"$BIN" uninstall >/dev/null
grep -q 'existing-user-server' "$TMPH/.claude.json"
echo "Day-0 smoke test PASSED cleanly!"
