> **Published release v0.3.3** has no `--repo` option. Checkout-specific servers require the **unreleased 0.4.0 source candidate**. See [installation and verification](#installation) before using the project examples.

```text
  ███╗   ███╗ ██████╗██████╗  ██████╗ ███████╗ █████╗ ██████╗ 
  ████╗ ████║██╔════╝██╔══██╗██╔════╝ ██╔════╝██╔══██╗██╔══██╗
  ██╔████╔██║██║     ██████╔╝██║  ███╗█████╗  ███████║██████╔╝
  ██║╚██╔╝██║██║     ██╔═══╝ ██║   ██║██╔══╝  ██╔══██║██╔══██╗
  ██║ ╚═╝ ██║╚██████╗██║     ╚██████╔╝███████╗██║  ██║██║  ██║
  ╚═╝     ╚═╝ ╚═════╝╚═╝      ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝
```

**Ultra-lightweight Rust switchgear for MCP — unify Claude Code, Codex CLI, Antigravity, Cursor, Gemini CLI, OpenCode, and Windsurf across every machine.**

[![Status](https://img.shields.io/badge/source-0.4.0%20candidate-7c3aed?style=flat-square)](#cli-reference)
[![Language](https://img.shields.io/badge/built%20with-Rust-f97316?style=flat-square)](#installation)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2563eb?style=flat-square)](#license)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-475569?style=flat-square)](#installation)
[![Protocol](https://img.shields.io/badge/protocol-MCP%20%2B%20OAuth%202.1-10b981?style=flat-square)](https://modelcontextprotocol.io)
[![Exposure](https://img.shields.io/badge/mode--b-FUSE--free%20CLI%20%2B%20SKILL.md-0ea5e9?style=flat-square)](#hybrid-exposure-native-mcp-vs-foldercli--skillmd)

[Architecture Spec](docs/ARCHITECTURE.md) · [Agent Contract](AGENTS.md) · [Quick Start](#quick-start) · [Zero-Pollution Day-0 Test](#zero-pollution-day-0-sandbox) · [Multi-Device Security](#multi-device-trust-boundaries) · [CLI Reference](#cli-reference)

---

## Why MCPGear?

Switching between **Claude Code**, **Codex CLI**, and **Antigravity** across a personal **MacBook** and headless **Mac mini / Linux** workers breaks down at the MCP layer:

- **Three incompatible config systems:** `~/.claude.json` (mixed runtime JSON), `~/.codex/config.toml` (TOML tables), and Antigravity's `mcp_config.json` (`serverUrl` instead of `url`).
- **Broken MCPs break your agent:** One expired token or failing MCP server can hang or disrupt host startup (especially noticeable in Antigravity).
- **Repeated auth & unsafe multi-device sharing:** Logging in separately per agent/machine, battling headless callbacks or locked keychains, and risking personal tokens leaking onto dev workers.
- **Context bloat & orchestrator friction:** Raw MCP outputs flood context, and multi-agent orchestrators lack a clean way to inspect live MCP state and pass safe usage hints to delegated child agents.

---

## Design Goals

- **Ultra-Lightweight & Scale-to-Zero Children:** Pure Rust single binary with no Electron/Node/Docker runtime. Stdio MCP children are never pre-spawned and idle stateless children are reaped (`0` idle child processes); daemon RSS and startup latency are tracked separately in CI.
- **Two-Sided Modularity:** Isolated Rust crates (`core`, `auth`, `transports`, `agent-adapters`, `daemon`, `cli`) with versioned golden fixtures so breaking changes in either MCP servers or AI coding agents stay contained.
- **Fault-Tolerant Proxy & Bounded Startup:** Native `mcpgear proxy <id>` trips fast on definite failures, serves the cached/approved tool catalog plus a reserved `mcpgear_health` tool (so hosts that cache their first `tools/list` never get stuck), and avoids hanging startup.
- **Non-Git Trust Root + Mandatory Local Bindings:** Keep server catalogs in Git (`mcpgear.yaml`), while each host enforces a non-Git ceiling (`machine.toml` — root-owned `/etc/mcpgear/machine.toml` on headless/CI hosts) with mandatory `[bindings.<server>]` pinning every credential destination and stdio executable.
- **Minimized Secret Exposure:** Secrets never enter Git, provider configs, or agent env; owned secret buffers use `zeroize`, and a daemon egress **Output Secret Scrubber** redacts registered secrets from results, errors, logs, and overflow files.
- **Agent-First & Orchestrator-Ready:** Hybrid Native + FUSE-free Mode B (`mcpgear call` with `--fields`, `--max-bytes`, `--compact`, self-healing exit `2`, flat per-server `SKILL.md`), allowlist-only Mode B in v0.1 (OS human-presence `confirm` + hooks in v0.2), and `mcpgear brief` for safe orchestrator handoff.

---

## Architecture at a Glance

```text
    Machine-Local Trust Root (non-Git)         Git-Synced Catalog (Zero Secrets)
    /etc/mcpgear/machine.toml (headless)       mcpgear.yaml + profiles/ + locks/
    ~/.local/state/mcpgear/machine.toml        (can ONLY narrow local bindings)
                     │                                         │
                     └────────────────────┬────────────────────┘
                                          ▼
                   ┌────────────────────────────────────────────┐
                   │         mcpgear (Control Plane CLI)        │
                   │  Mandatory Bindings · Policy · 3-Way Merge │
                   └─────────────┬────────────────┬─────────────┘
                                 │                │
            Mode A: Native Sync  │                │  Mode B: FUSE-Free Skills
            (ownership-safe)     │                │  (macOS & Linux, no FUSE)
                                 ▼                ▼
    ┌────────────────────────────────┐    ┌────────────────────────────────────┐
    │ Claude  ~/.claude.json         │    │ Flat per-server SKILL.md copies    │
    │ Codex   ~/.codex/config.toml   │    │   ~/.claude/skills/mcpgear-<id>/   │
    │ Antigr. mcp_config.json        │    │   ~/.agents/skills/mcpgear-<id>/   │
    │   └─► /abs/mcpgear proxy <id>  │    │   ~/.gemini/config/skills/...      │
    └────────────────┬───────────────┘    │ Calls: `mcpgear call <id> <tool>`  │
                     │                    │ Orchestrators: `mcpgear brief`     │
                     └──────────────────┬─┴────────────────────────────────────┘
                                        │  ~/.local/state/mcpgear/run/data.sock
                                        ▼
                   ┌────────────────────────────────────────────┐
                   │          mcpgeard (Local Daemon)           │
                   │  Per-Client Sessions · Circuit Breaker     │
                   │  Mode B Pool & Reaper · Egress Scrubber    │
                   │  v0.2: OAuth 2.1 · Signed Locks · Confirm  │
                   └────────────────────┬───────────────────────┘
                                        │
                  ┌─────────────────────┼─────────────────────┐
                  ▼                     ▼                     ▼
          Remote HTTP MCPs      Local Stdio MCPs     Tailnet Dev Gateway
          (Linear, Sentry...)   (Lazy spawn/reap)    (v0.3 feature-gated)
```

Read the complete specification, security boundaries, and 6-crate dependency graph in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Installation

### Build and verify the local 0.4.0 candidate

Start in a checkout containing the candidate changes. The workspace version in
`Cargo.toml` must be `0.4.0`. The candidate has no published tag, binary or
Homebrew formula. Use the explicit binary path to avoid testing an older
installation on your PATH.

```bash
cargo build --locked --release -p mcpgear
bin="$PWD/target/release/mcpgear"
python3 -I scripts/candidate-smoke.py "$bin"
MCPGEAR_BIN="$bin" ./scripts/day0-smoke.sh
git rev-parse --short HEAD  # compare with the commit printed for Git builds
```

Use Python 3.11+ for the candidate runner (`tomllib`), Bash for
[Day-0](#zero-pollution-day-0-sandbox), and system Git and `/usr/bin/python3`
for the offline fixtures. Pass the same trusted executable to both commands.
Each uses a fresh home, local stdio mocks and private daemon sockets. Use a
host without `/etc/mcpgear/machine.toml`. The candidate runner checks `0.4.0`
and all five `--repo` commands, previews enrollment and removal, and seeds
public bindings for two temporary Git checkouts without requesting approval.
It manages a foreground daemon. Run Day-0 separately to check auto-start.
See [local verification](docs/RELEASING.md#local-verification) for coverage.

#### Switch builds and check your editor

1. **Prepare.** For a separate install, run
   `cargo install --locked --path crates/cli --root "$HOME/.local/mcpgear-candidate"`
   and repeat the smoke with that root's `bin/mcpgear`. On an existing setup,
   keep the old binary and record its path. Close editors, stop any managed
   service and run the old binary's `daemon stop`. Privately back up the catalog,
   local state, generated files and affected editor configs together.
2. **Activate.** Put the candidate's directory first on PATH for both your shell
   and editor. Verify `command -v mcpgear` and `mcpgear --version` in each launch
   environment. For a new setup, follow [Quick Start](#quick-start). For an
   upgrade, keep your existing configuration, run `mcpgear validate`, review
   `mcpgear sync --dry-run`, then run `mcpgear sync` to refresh absolute global
   proxy paths. Regenerate any installed unit with `mcpgear daemon service-unit`
   for your platform before restarting it. Otherwise the next call starts the daemon.
3. **Check recognition manually.** After [project sync](#keep-mcp-servers-local-to-a-git-checkout),
   reopen each trusted checkout separately. Compare the editor's MCP list with
   `mcpgear status --repo . --json`. In the example, expect `github` in both,
   `alpha-tools` only in alpha and `beta-tools` only in beta. List tools or run
   a known read-only test tool in each project. If a server is missing, check
   project trust, the proxy's working directory and PATH, and `mcpgear doctor`.
   A successful smoke cannot establish what an editor loaded.
4. **Return to v0.3.3.** Close editors. With the candidate still active, preview
   `mcpgear rollback --repo <path> --dry-run --json` for **each** checkout and
   apply without `--dry-run` after reviewing. Resolve conflicts first. Rollback
   keeps registrations. Unless restoring a backup, [remove the project grants](#keep-mcp-servers-local-to-a-git-checkout)
   with the candidate. Stop its service and daemon. If using a backup, restore
   the matching pre-upgrade files together, preserving any newer user edits.
   Never run v0.3.3 against repo-only grants. Restore the old PATH and service
   unit, validate, preview global sync, then sync and recheck the editor.

### Published release channels (v0.3.3, no `--repo`)

> Tagged `v*` releases under **PermissionLabs** (`PermissionLabs/mcpgear`) publish **SHA-256 checksum-verified prebuilt binaries** (macOS ARM64/x86_64 & Linux x86_64, built with `--features tailnet-gateway`) via [GitHub Releases](https://github.com/PermissionLabs/mcpgear/releases) — never unverified `curl | sh` scripts for a credential-handling daemon.

#### Prebuilt Release Binary (Verified via `SHA256SUMS.txt` — `v0.3.3`)

```bash
# Pick your target: mcpgear-macos-arm64.tar.gz | mcpgear-macos-x86_64.tar.gz | mcpgear-linux-x86_64.tar.gz
VER=v0.3.3
ASSET=mcpgear-macos-arm64.tar.gz
curl -fsSLO "https://github.com/PermissionLabs/mcpgear/releases/download/${VER}/${ASSET}"
curl -fsSLO "https://github.com/PermissionLabs/mcpgear/releases/download/${VER}/SHA256SUMS.txt"
grep "  ${ASSET}\$" SHA256SUMS.txt | shasum -a 256 -c -
tar -xzf "${ASSET}"
install -m 755 mcpgear ~/.local/bin/mcpgear
mcpgear --version
```

#### Homebrew & Cargo

Formula template ([`docs/homebrew/mcpgear.rb`](docs/homebrew/mcpgear.rb)) and crates.io workspace metadata are ready in-repo (see [`docs/RELEASING.md`](docs/RELEASING.md) for tap setup and topological `cargo publish` instructions):

```bash
# Homebrew Tap (once PermissionLabs/homebrew-tap is published)
brew install permissionlabs/tap/mcpgear

# Cargo (once published to crates.io, or install directly from tag)
cargo install --git https://github.com/PermissionLabs/mcpgear --tag v0.3.3 --locked
```

---

## Quick Start

### 1. Initialize your machine trust root & add your first MCP server in 1 line

```bash
mcpgear init --machine macbook --trust-tier personal

# Remote HTTP / OAuth 2.1 MCP (auto-discovers OAuth 2.1, pins with Touch ID/polkit, opens browser login!)
mcpgear add linear https://mcp.linear.app/mcp

# Local stdio MCP (resolves absolute executable, scans args for secrets, pins with Touch ID/polkit)
mcpgear add playwright --credential-class public -- npx -y @playwright/mcp@0.0.42

# Sync once to wire Claude Code, Codex CLI, and Antigravity together:
mcpgear sync --dry-run && mcpgear sync

# Remove cleanly anytime:
mcpgear remove linear --revoke
```

Or migrate existing MCP servers from Claude Code, Codex CLI, Antigravity, Cursor, Gemini CLI, OpenCode, or Windsurf (**strips env/header values and skips recognized credential-bearing CLI args/URL queries; always review URL paths & args before committing `mcpgear.yaml`**):

```bash
# Preview everything eligible from Claude / Codex / Antigravity (zero writes)
mcpgear import --from claude --dry-run

# Incremental 1-server migration (optional: --normalize-ids, --expose folder|native|both, --provider <agent>)
mcpgear import --from antigravity --only playwright --credential-class public --dry-run
mcpgear import --from antigravity --only playwright --credential-class public

# Remote HTTP OAuth 2.1 server onboarding (read-only metadata discovery + single-server pinned issuer/identity import)
mcpgear auth discover https://mcp.linear.app/mcp
mcpgear import --from claude --only linear --auth oauth2 \
  --oauth-issuer 'https://mcp.linear.app' --expected-email-domain your-domain.com
mcpgear auth login linear

# Then hand over native ownership from the source editor (ONLY when the server targets that editor as native/both):
mcpgear validate && mcpgear daemon stop
mcpgear adopt playwright --agent antigravity
mcpgear sync --dry-run && mcpgear sync --force playwright
```

### 2. Define broker aliases & mandatory bindings in `~/.local/state/mcpgear/machine.toml`

```toml
schema_version = 1
machine_id = "macbook"
trust_tier = "personal"
max_credential_classes = ["public", "dev", "personal"]

[secret_brokers.op-dev]
argv = ["/usr/local/bin/op-dev-run", "read", "op://dev/{key}/credential"]
key_pattern = "^[A-Za-z0-9_-]{1,64}$"

# Every credential-bearing or stdio server MUST have a local binding
[bindings.sentry-dev]
credential_class = "dev"
canonical_origin = "https://mcp.sentry.dev"
allowed_secret_refs = ["exec://op-dev/sentry_dev_token"]

[bindings.playwright]
credential_class = "public"
command = "/opt/homebrew/bin/npx"
argv = ["-y", "@playwright/mcp@0.0.42"]
```

### 3. Declare MCP servers in `~/.config/mcpgear/mcpgear.yaml`

> Note: Stdio entries execute local commands under the daemon UID and require a matching `[bindings.<server>]` entry in `machine.toml`.

```yaml
apiVersion: mcpgear/v1alpha1
defaults:
  expose: native
  proxy: uds
  credential_class: personal
  idle_timeout_secs: 300

servers:
  playwright:
    description: "Interactive browser automation"
    transport:
      type: stdio
      command: "/opt/homebrew/bin/npx"
      args: ["-y", "@playwright/mcp@0.0.42"]
      lifecycle: stateful
    auth:
      type: none
    credential_class: public
    expose: native

  sentry-dev:
    description: "Sentry staging/dev telemetry"
    transport:
      type: http
      url: "https://mcp.sentry.dev/mcp"
    auth:
      type: bearer
      secret_ref: "exec://op-dev/sentry_dev_token"
    credential_class: dev
    expose: folder
    tools:
      # v0.1 Mode B is allowlist-only (unlisted tools are denied)
      allow: ["list_issues", "get_issue", "get_trace"]
```

### 4. Preview diffs, sync all providers, and let `mcpgeard` auto-start on demand

```bash
mcpgear validate                    # Verify trust root, bindings, and catalog schema
mcpgear sync --dry-run              # Inspect redacted 3-way merge diffs first
mcpgear sync                        # Apply native configs + materialize Mode B skills
mcpgear doctor                      # Check daemon status, shadow configs & sandbox socket path
```

Use `mcpgear sync --dry-run --json` to preview stale skills in
`skills_planned_removals`. Only completed deletions appear in `skills_removed`.
If cleanup fails, `sync` exits with status 1 and lists the affected paths and
errors in `skills_failed_removals` when using `--json`. Other changes may
already have been applied. Check the reported paths before retrying.

> `mcpgear call`, `mcpgear proxy`, `mcpgear brief`, `mcpgear resources`, `mcpgear read`, and `mcpgear diff` automatically start a detached `mcpgeard` background daemon when `data.sock` is not running (set `MCPGEAR_NO_AUTOSTART=1` to disable). The daemon outlives the session that started it, and a running `mcpgear proxy` reconnects on its next request if the daemon was restarted. A request that was already in flight is answered with an error and never re-sent. For boot-time startup, generate a service template via `mcpgear daemon service-unit --platform launchd|systemd`.

### 5. One-Shot OAuth 2.1 & Headless Relay

```bash
# Authenticate pending OAuth MCPs (with OS human-presence check & expected_identity verification)
mcpgear auth login --all

# On headless mini-1 (PKCE code_verifier stays strictly on mini-1)
mcpgear auth login linear --headless
```

On an interactive personal Mac the tokens are kept in your login keychain. Everywhere else they
stay in `~/.local/state/mcpgear/oauth-tokens.json` (`0600`). After you install or update `mcpgear` on
such a Mac, run `mcpgear auth unlock` once. It also replaces a daemon of the previous version. See [token storage](docs/TOKEN_STORAGE.md).

### Keep MCP servers local to a Git checkout

**Requires 0.4.0 (unreleased).** The published v0.3.3 CLI does not accept
`--repo`. The candidate supports one global catalog with checkout-specific grants. For
example, keep an existing global `github` server and enroll two local servers
from a directory containing the `alpha` and `beta` checkouts. Replace the
example binaries with trusted executables on your PATH. Enrollment and removal
require the usual human approval.

```bash
mcpgear add alpha-tools --repo ./alpha --dry-run -- alpha-mcp
mcpgear add alpha-tools --repo ./alpha -- alpha-mcp
mcpgear add beta-tools --repo ./beta -- beta-mcp

mcpgear status --repo ./alpha --json
mcpgear sync --dry-run                  # global servers and skills only
mcpgear sync
mcpgear sync --repo ./alpha --dry-run --json
mcpgear sync --repo ./alpha
mcpgear sync --repo ./beta
```

| Working directory | Servers visible to `status`, `brief` and dispatch |
|---|---|
| `alpha` or its subdirectories | `github`, `alpha-tools` |
| `beta` or its subdirectories | `github`, `beta-tools` |
| Another checkout or no workspace context | `github` |

`status` labels each server `global` or `repo`. The usual credential ceiling,
provider filters, exposure modes, tool policy, signed locks and confirmation
rules still apply. For Mode B, choose `--expose both` or `folder`, configure
`tools.allow` in the user catalog, and use stateless stdio or HTTP. Run
`mcpgear call` and `mcpgear codegen` inside the checkout. Codegen defaults to
`~/.mcpgear/repos/<checkout-id>/sdk` for enrolled checkouts and checkouts with local policy. Use distinct
directories when specifying `--out`. Project sync only wires native entries.
Use `brief` to discover project Mode B servers. Global skills stay global.

| Provider | Project target relative to checkout root |
|---|---|
| Claude Code | `.mcp.json` |
| Codex CLI | `.codex/config.toml` |
| Antigravity | `.agents/mcp_config.json` |
| Cursor, opt-in | `.cursor/mcp.json` |
| Gemini CLI, opt-in | `.gemini/settings.json` |
| OpenCode, opt-in | `opencode.json` |
| Windsurf | Global only, reported as unsupported by project sync |

Project files reference `mcpgear proxy <id>` through PATH. They may include
provider flags and disabled tool names. Executable paths, upstream arguments,
credentials and checkout paths stay out of generated project entries. Review the
diff before sharing files. Your editor must trust the project, find the intended
`mcpgear` executable on PATH and launch the proxy inside that checkout. An editor
that starts proxies elsewhere cannot select the local grant. Restart older
daemons and editor sessions after upgrading.

A repo-only stdio server starts in its pinned checkout root, even for a call
from a subdirectory. Global servers keep the daemon's working directory.
Only enroll executables and checkout contents you trust. Repository data can
affect how an upstream resolves relative paths or loads its own configuration.

A server ID must be unique across the machine. `add --repo` records `repo_only`
in the user catalog and binds the canonical root and checkout identity in
`machine.toml`. The closest `.git` directory or worktree file defines the
boundary. Each worktree needs its own grant. Moving or replacing a checkout
invalidates the grant. Use the original absolute root when removing a stale
binding. A shared project config, `mcpgear trust`, or a cloned catalog alone
cannot authorize a project server. Keep machine state outside the checkout.
Scope selects servers for cooperative clients under one OS account. A process
with the same UID can change directories or supply another CWD over IPC.

A checkout's `.mcpgear.yaml` can only narrow policy. Restrictions accumulate
from the root to the caller's directory. Native tool listing and calls both
honor the intersection. For example, to hide a tool in `alpha`, save this overlay at its root.

```yaml
overrides:
  alpha-tools:
    deny_tools: [delete_item]
```

Project sync uses root policy, performs a three-way merge and keeps a separate
ownership ledger under the local state directory. It rejects linked project
targets and malformed files. Resolve unmanaged collisions manually. A forced
sync still needs approval and only affects previously managed IDs. Each file
is replaced atomically. The whole set of files is not a single transaction.

Both `sync --repo` and `rollback --repo` accept `--json`. Setup errors before target selection (including invalid checkouts or unreadable ownership state) can exit with diagnostics on stderr and no JSON. Once project targets
are selected, read `status` alongside the exit code and each target's `wrote`
flag. A listed change can be a plan, including when a real run is blocked.

| Status | Meaning |
|---|---|
| `dry_run` | Preview succeeded. No files were written. |
| `preflight_blocked` | A conflict or invalid target blocked the entire run, including clean providers. No project files changed. |
| `applied` | All selected providers completed. Unchanged files have `wrote: false`. |
| `failed` | No provider file or ownership update was saved before the failure. |
| `partial` | Processing stopped after a provider file or ownership update was written. Earlier changes remain in place. |

On failure (exit 1), `unprocessed_providers` includes every incomplete provider,
including the one that failed. Review `targets[].conflicts`, `error` and
`recovery`. Resolve collisions without discarding user edits, then repeat the
same operation with `--dry-run` from the checkout. To undo recorded sync
writes, preview `rollback --repo` first. It covers **all** entries managed in
that checkout, including earlier runs. If `error.stage` is `ledger`, a file
may have been written without recording ownership. Check the failed provider's
`target_path` and `wrote` flag. Repair the storage at `error.path` first.
New entries can appear unmanaged, while updates and removals can leave stale
ownership. Preview the same operation again. Retrying rollback can clear
stale ownership after a removal, even when no file needs rewriting.
MCPGear does not create a backup of your entire provider file.

```bash
mcpgear rollback --repo ./alpha --dry-run --json
mcpgear rollback --repo ./alpha          # remove managed entries, keep enrollment
mcpgear remove alpha-tools --repo ./alpha --dry-run
mcpgear remove alpha-tools --repo ./alpha
mcpgear sync --repo ./alpha              # also prunes entries after a removal
```

If a shared catalog contains a repo-only server with no local binding,
`validate --json` lists it under `unbound_repo_servers`. It stays inactive.
Use `remove <id> --dry-run` to preview removing that entry from the shared
catalog. Removing it can affect other machines. Validation checks local grants
even from outside their checkout. Before moving an OAuth checkout, use
`remove <id> --repo <original-absolute-path> --revoke` if the associated
authorization should also be revoked. The original absolute path also works
after the move. Revocation requires the original catalog entry and binding.

Global rollback and uninstall leave project files alone. Roll back each project
before moving it or uninstalling the executable.

### Zero-Pollution Day-0 Sandbox

Want to test fresh-user onboarding (`init → import → sync → auto-start → call → proxy → codegen → rollback`) without touching your real `~/.claude.json`, `~/.codex/config.toml`, or `~/.local/state/mcpgear`?

```bash
./scripts/day0-smoke.sh
# Or run the automated compiled-binary Day-0 integration suite:
cargo test -p mcpgear --test onboarding_e2e
```

---

## Hybrid Exposure: Native MCP vs. Folder/CLI + `SKILL.md`

`mcpgear` draws from two complementary patterns without Linux FUSE or macOS kernel extensions:
- **[`openai/mcpfs`](https://github.com/openai/mcpfs)** (tools exposed as Unix commands & readable files)
- **Anthropic Agent Skills (`SKILL.md`)** (progressive discovery) & **Code Execution with MCP** (filtering large outputs and chaining calls in local scripts before anything enters model context)

| Mode | Best For | Output Filtering | Permission Model |
|---|---|---|---|
| `expose: native` | Stateful / interactive MCPs (Playwright, UI bridges) | Raw MCP tool response | Provider's native MCP tool prompts + daemon binding/ACL + circuit breaker |
| `expose: folder` | Large SaaS / API / DB MCPs across Claude, Codex & Antigravity | Built-in `--fields` / `--max-bytes` / `--compact` or `jq` pipes | **v0.1:** Explicit `tools.allow` allowlist · **v0.2:** Signed locks + OS human-presence `confirm` (exit `7`) + hooks |
| `expose: both` *(v0.2)* | Gradual migration or mixed interactive + scripted pipelines | Both | Both |

```bash
# Canonical Mode B invocation (prefer --stdin for sensitive arguments)
printf '{"project":"api","limit":10}' \
  | mcpgear call sentry-dev list_issues --stdin --fields id,title,level --max-bytes 4096

# Multi-agent orchestrator handoff (sanitized, ~2 KB capped, zero probing)
mcpgear brief --for codex --markdown
```

---

## Multi-Device Trust Boundaries

Share one `~/.config/mcpgear` Git repository across your personal MacBook and headless `mini-1` / `mini-2` workers while enforcing strict per-host ceilings outside Git:

```toml
# /etc/mcpgear/machine.toml on mini-1 (root-owned, NEVER synced to Git)
schema_version = 1
machine_id = "mini-1"
trust_tier = "dev-headless"
max_credential_classes = ["public", "dev"]
headless = true
lock_write = false
```

- Servers tagged `credential_class: personal` or `prod` are **blocked at compile time and runtime** on `mini-1` / `mini-2`.
- Git overlays can only *raise* a server's `credential_class` or *narrow* approved bindings and tool allowlists—never weaken `machine.toml`.
- **OAuth identity pinning & signed locks (`v0.2`):** OAuth logins verify `expected_identity` after token exchange (revoking/discarding mismatched tokens), and headless hosts accept only SSH-signed `locks/*.json` entries.
- **Tailnet Dev Gateway (`v0.3`, `--features tailnet-gateway`):** `WhoIs`-authenticated peers, hub ceiling `<= dev`, non-Git per-peer/per-tool read-only-by-default exports for multi-host dev setups.

---

## How MCPGear Compares

| Tool | Primary Focus | Multi-Provider Sync (Claude/Codex/Antigravity/Cursor/Gemini/OpenCode/Windsurf) | Per-Host Security Ceiling | Mode B (FUSE-Free CLI + `SKILL.md`) |
|---|---|---|---|---|
| **MCPGear** | Ultra-lightweight Rust harness, auth daemon & circuit breaker | Yes (modular adapters, 3-way semantic merge, `import`) | Yes (non-Git `machine.toml`, mandatory bindings, identity check, signed locks, scrubber) | Yes (POSIX CLI + flat `SKILL.md` + `brief` + `codegen` + confirm/hooks) |
| **`openai/mcpfs`** | Experimental Linux FUSE/virtio-fs MCP mount | No | No | Linux FUSE only (requires kernel FUSE) |
| **Docker MCP Gateway / MetaMCP / 1MCP** | Containerized or central MCP aggregator | Manual client wiring | Central proxy model | No |
| **Config-sync tools (`bridle`, `mcp-dock`)** | Client config synchronization | Partial | No unified auth/policy daemon | No |
| **`mcp-remote`** | Single-server stdio-to-HTTP OAuth bridge | Per-server manual wiring | No | No |

---

## CLI Reference

All 0.4.0 entries refer to the local source candidate. Global `sync --json`
and `status --json` already exist in v0.3.3. `rollback --json` requires
`--repo`. `uninstall` has no checkout option.

| Command | Minimum version | Description |
|---|---|---|
| `mcpgear init` | v0.1 | Create machine-local `machine.toml` trust root and `~/.config/mcpgear` |
| `mcpgear add <id> [--repo <path>] ...` / `remove <id> [--repo <path>]` | v0.3.0 global, 0.4.0 for `--repo` | Enroll or remove a global or checkout-specific server with human approval. Both support `--dry-run`. |
| `mcpgear import --from <agent> [--path <file>] [--credential-class ...] [--dry-run] [--json]` | v0.3 | Migrate existing MCP servers from Claude/Codex/Antigravity/etc. (strips env/header secrets & skips secret-bearing args/URLs) |
| `mcpgear validate [--json]` | v0.1 | Validate trust root, mandatory bindings, gateway config, and catalog schema |
| `mcpgear daemon start \| stop \| service-unit` | v0.1 / v0.3 | Run or stop `mcpgeard`, or print macOS `launchd` / Linux `systemd --user` unit templates |
| `mcpgear proxy <server>` | v0.1 | Native stdio bridge invoked by coding agents over `data.sock` (auto-starts daemon if needed) |
| `mcpgear sync [--repo <path>] [--dry-run] [--force <id>] [--json]` | v0.1 global, 0.4.0 for `--repo` | Enforce bindings & policy gate, 3-way merge native configs, materialize flat Mode B skills |
| `mcpgear adopt <id> --agent <agent>` | v0.1 | Explicitly transfer an unmanaged provider entry into `mcpgear` ownership |
| `mcpgear status [--repo <path>] [--json]` | v0.1 base command, 0.4.0 for `--repo` | Show exposure mode, policy status, and daemon health |
| `mcpgear brief [--for <agent>] [--server <id>] [--json \| --markdown]` | v0.1 | Emit sanitized, bounded healthy-MCP summary & child-agent handoff hints |
| `mcpgear on <id>` / `off <id>` | v0.1 / v0.2 | Local toggle via `local.override.yaml` (`on` for non-public servers requires OS human presence) |
| `mcpgear call <server> <tool> [--json \| --stdin \| --arg k=v]` | v0.1 / v0.2 | Invoke a Mode B tool (`--fields`, `--max-bytes`, `--compact`, `--envelope`, `--raw`, `--ticket`) |
| `mcpgear rollback [--repo <path> [--json]]` / `uninstall` | v0.1 rollback, v0.2 uninstall, 0.4.0 for `--repo` and rollback `--json` | Cleanly remove `mcpgear`-owned entries without touching unmanaged entries, or full uninstall |
| `mcpgear doctor [--json]` | v0.1 | Verify daemon health, trust root, `.mcp.json` shadowing, foreign skills, and sandbox socket path |
| `mcpgear auth login <id \| --all> [--headless]` / `status` / `revoke` | v0.2 | Unified OAuth 2.1 PKCE login + post-login identity verification + RFC 7009 revocation |
| `mcpgear auth unlock` | 0.4 | After an install or update on a personal Mac: unlock the keychain, stop the previous daemon and take over the OAuth tokens. macOS may ask you to approve it |
| `mcpgear diff <id>` / `lock --approve <id> --key <ssh_key>` | v0.2 | Inspect upstream catalog drift and SSH-sign `locks/<id>.json` |
| `mcpgear approve <ticket>` | v0.2 | Trigger OS human-presence dialog for a `confirm`-tier tool ticket (`control.sock`) |
| `mcpgear permissions export --for <agent>` | v0.2 | Emit Claude Code `PreToolUse` / Codex `hooks.json` advisory guardrails |
| `mcpgear profile use\|clear` / `trust <repo>` | v0.2 | Narrow local active profiles or pin trusted workspace repositories (human-gated) |
| `mcpgear resources <id>` / `read <id> <uri>` | v0.2 | List and read MCP resources through `mcpgeard` (binary blobs spilled to `0600` files) |
| `mcpgear codegen [--lang py\|ts\|all] [--server <id>]` | v0.3 | Generate thin zero-dependency Python/TypeScript Mode B wrappers (`--stdin --envelope`) |

### Opt-In Additional Agent Adapters (`v0.3`)

In addition to **Claude Code**, **Codex CLI**, and **Antigravity** (enabled by default), `mcpgear` ships opt-in 3-way-merge adapters for **Cursor**, **Gemini CLI**, **OpenCode**, and **Windsurf** (`enabled = false` by default in `machine.toml` so uninstalled editors are never touched):

```toml
# Enable only the extra editors installed on this machine
[adapters.cursor]
enabled = true

[adapters.gemini_cli]
enabled = true

[adapters.opencode]
enabled = true

[adapters.windsurf]
enabled = true
```

### Feature-Gated Tailnet Dev Gateway (`--features tailnet-gateway`, `v0.3`)

For multi-host dev setups where worker nodes connect to a shared dev-only hub over Tailscale:

- Build with `cargo build --release --features tailnet-gateway`.
- Hardened hub invariants: hub ceiling MUST be `<= dev` (never `personal`/`prod`), peers are authenticated strictly via Tailscale LocalAPI `WhoIs` (never HTTP headers), narrow `/v1/gateway/tools/{list,call}` surface only, read-only by default (`allow_write = false`), `confirm`-tier tools are never exported remotely, per-peer sliding-window rate limits, egress secret scrubbing, and live narrow-only revocation via `machine.toml`.

---

## Non-Goals & Threat Model Limits

- **Not malware isolation:** `mcpgeard` serves same-UID processes over `0600` UDS; it does not defend against arbitrary same-UID malware. The macOS keychain stops such a process from copying OAuth tokens, not from calling tools through `data.sock` ([details](docs/TOKEN_STORAGE.md#what-it-does-not-stop)).
- **Not a prompt-injection firewall for tool outputs:** Catalog integrity pinning (`locks/*.json`) detects unexpected tool-schema/description changes, not prompt injections inside dynamic tool response data.
- **Scrubber boundaries:** The Output Secret Scrubber cannot redact binary blobs, secrets never registered with `mcpgeard` (e.g., a filesystem MCP reading dotfiles), or a malicious upstream server intentionally transforming a secret before echoing it.
- **Sandbox implication:** Allowing a sandboxed agent to connect to `data.sock` explicitly grants it the daemon's network capabilities for permitted servers.

---

## For AI Agents

Coding agents operating in environments with `mcpgear` should follow [`AGENTS.md`](AGENTS.md) (and the guardrail preamble embedded in every generated `SKILL.md` and `mcpgear brief` output).

---

## Roadmap

- [x] **Design & Cross-Review (R1 + R2):** Architecture specification (`docs/ARCHITECTURE.md`, Draft r4) cross-reviewed twice by Codex & Claude
- [x] **Phase 0:** Live provider fixture verification (Claude Code `2.1.337`, Codex CLI `0.172.0`, Antigravity) documented in [`docs/PHASE0_SPIKE.md`](docs/PHASE0_SPIKE.md)
- [x] **Phase 1 (`v0.1`):** Non-Git `machine.toml` + mandatory bindings, 6-crate Rust workspace, semantic 3-way merge (`toml_edit` CST for Codex), `mcpgeard` per-client UDS proxy + cached-catalog circuit breaker (`mcpgear_health`) + Mode B stateless pool & idle reaper + `core::redact` egress Secret Scrubber, allowlist-only Mode B CLI + flat `SKILL.md` + `brief`
- [x] **Phase 2 (`v0.2`):** Unified OAuth 2.1 PKCE (`oauth-quirks.toml`, `--all`, identity verification, headless relay), SSH-signed `locks/*.json`, OS human-presence `confirm` tickets + `control.sock` + Claude/Codex hooks, inverse 3-way rollback, `launchd`/`systemd` socket activation
- [x] **Phase 3 (`v0.3.0`):** Feature-gated Option B Tailnet Dev Gateway (`WhoIs`, hub ceiling `<= dev`, per-peer/per-tool exports), optional `mcpgear codegen --lang py|ts`, one-step `mcpgear add`/`remove`/`import`, native macOS `LAContext` Touch ID FFI, additional provider adapters, idempotent `sync`
- [x] **v0.3.1:** Hardened macOS `Tailscale.app` WhoIs fallback + dynamic Linux socket probing, safe `adopt --agent all` preflight + PreToolUse guard, fail-closed OAuth discovery with `User-Agent` + strict RFC 6749 scope validation, safe `~` path expansion, commit-tagged `--version`
- [x] **v0.3.2:** RFC 8414/7591 DCR `grant_types` negotiation & response validation, static `--oauth-client-id` / `--oauth-cimd-url` / `--oauth-quirk` (`[providers.expo]`), login-before-write `add` with config/token lock serialization & CAS, `auth_required` vs `store_locked` separation, OAuth stdin hang & synthetic SSH fixes, and Linux `clippy` fixes
- [x] **v0.3.3:** Open `mcpgear proxy` sessions refresh expired OAuth tokens and reconnect after a daemon restart, without ever re-sending a dispatched call; `mcpgear-auth` packaging fix for crates.io
- [ ] **0.4.0 (local candidate)** includes checkout-specific enrollment, policy, sync and rollback recovery, plus explicit HTTP body failures. See the [change log](docs/RELEASING.md).

---

## License

Dual-licensed under [**MIT**](LICENSE-MIT) or [**Apache-2.0**](LICENSE-APACHE).
