# MCPGear Architecture Specification

> **Status:** Draft r4 (Post Codex & Claude Round 2 Cross-Review — Ready for Phase 0 Spike)  
> **Project Name:** **`mcpgear`** (CLI: `mcpgear`, Daemon: `mcpgeard`)  
> **Repository:** Public open-source repository under **PermissionLabs** (`PermissionLabs/mcpgear`, Rust workspace)  
> **Scope:** Ultra-lightweight, modular, agent-first MCP management harness for **Claude Code**, **Codex CLI**, and **Antigravity** (plus extensible adapters), targeting macOS (primary) and Linux.

---

## 1. Problem Statement & Core Design Pillars

Switching between coding agents (**Claude Code**, **Codex CLI**, **Antigravity**) across a personal **MacBook** and headless **Mac mini / Linux** worker nodes breaks down at the Model Context Protocol (MCP) layer:

1. **Fragmented Provider Schemas:** Each client uses different config locations, formats (JSON vs. TOML), transport keys (`type: "http"` + `url` vs. `[mcp_servers.<id>]` vs. `serverUrl`), disable semantics, and mixed runtime state (`~/.claude.json`).
2. **Auth & Secret Sprawl:** OAuth 2.1 logins are duplicated per provider per machine, concurrent refresh-token rotations race across agents, static keys risk leaking into dotfiles, and headless workers cannot easily complete local browser OAuth callbacks or unlock GUI keychains.
3. **Host Startup Fragility:** Broken, slow, or unauthenticated MCP servers can hang or crash host startup (especially noticeable in Antigravity), breaking workflows until configs are manually edited.
4. **Multi-Device Security Boundaries:** A personal laptop may hold personal/production tokens, whereas headless dev workers (`mini-1`, `mini-2`) must **never** receive human personal credentials and must resolve dev-only secrets through machine-local allowlisted brokers.
5. **Payload Bloat & Orchestrator Friction:** Raw MCP tool responses flood model context, tool discovery/filtering differs across agents, and multi-agent orchestrators lack a single fast way to discover healthy MCPs and pass usage instructions to delegated child agents.

### Five Core Design Pillars

1. **Ultra-Lightweight & Scale-to-Zero:** Single static Rust binary with no Electron, Node, or Docker runtime. Idle stdio children are never pre-spawned and are reaped when unused (`0` idle child processes); Mode B remote HTTP MCPs require zero persistent per-client proxies. Daemon RSS and startup latency are tracked separately in CI benchmarks.
2. **Two-Sided Modularity (Built for Ecosystem Churn):** Because `mcpgear` sits between two fast-moving worlds (**MCP providers/specs** <-> **Claude/Codex/Antigravity**), agent adapters (configs, skills, hooks), MCP transport revisions, secret brokers, and OAuth quirk profiles are isolated behind small Rust traits + golden fixture tests so third-party churn stays localized to one adapter or transport crate.
3. **Fault-Tolerant Usability & Orchestrator-First UX:** Bounded startup latency targets (verified per host in Phase 0), degraded-mode cached catalogs + `mcpgear_health` diagnostic tool so broken MCPs do not wedge host startup, instant plug/unplug (`mcpgear on` / `off`), one-shot OAuth walkthrough (`mcpgear auth login --all` in v0.2), and `mcpgear brief` for safe, bounded orchestrator-to-child handoff.
4. **Agent-First Token Efficiency:** Flat per-server `SKILL.md` discovery, lazy `TOOLS.md` + schemas, canonical `mcpgear call` with built-in `--fields` / `--max-bytes` / `--compact` shaping, and bounded self-healing schema error hints on exit `2`.
5. **Minimized Secret Exposure (Defense-in-Depth):** Zero secrets in Git or provider configs, machine-local `machine.toml` trust root with mandatory credential/executable bindings, OS-backed human-presence approvals (v0.2), `zeroize` on owned secret buffers, and a daemon egress **Output Secret Scrubber** across results, errors, logs, and spill files.

---

## 2. System Overview: Three-Plane Architecture

```text
+========================================================================================+
|                            PLANE 1: CONTROL PLANE                                      |
|  Machine-Local Trust Root (non-Git):  /etc/mcpgear/machine.toml (headless/ci, root)    |
|                                       ~/.local/state/mcpgear/machine.toml (personal)   |
|  Git-Synced Catalog (zero secrets):   mcpgear.yaml + profiles/*.yaml + locks/*.json    |
|  Compiler: Mandatory Local Bindings · Monotonic Policy · Semantic 3-Way Merge          |
+===========================================+============================================+
                                            |
                     Mode A: Native sync    |    Mode B: FUSE-free materialize
                     (ownership-safe)       |    (flat per-server SKILL.md + CLI)
                      +---------------------+----------------------+
                      v                                            v
+===========================================+   +========================================+
|       PLANE 2: AUTH & TRANSPORT PLANE     |   |        PLANE 3: EXPOSURE PLANE         |
|  mcpgeard (Local Rust Daemon)             |   |                                        |
|  - Sandbox-safe UDS (`data.sock`, 0600)   |<--+  Mode A: Native MCP Sync               |
|    + `control.sock` (v0.2 human-gated)    |   |  - Claude Code / Codex / Antigravity   |
|  - Per-connection upstream MCP sessions   |   |    via `/abs/path/mcpgear proxy <id>`  |
|  - Circuit breaker (cached catalog +      |   |    (or local plugin bundle if viable)  |
|    reserved `mcpgear_health` fallback)    |   |                                        |
|  - Lazy stdio spawn + pooled Mode B       |   |  Mode B: FUSE-Free Folder/CLI + Skills |
|  - Mandatory binding verification         |<--+  - v0.1: Allowlist-only `mcpgear call` |
|  - Egress Secret Scrubber (`core::redact`)|   |  - v0.2: Risk tiers + hooks + confirm  |
|  - OAuth 2.1 + signed locks (v0.2)        |   |  - Flat per-server `SKILL.md` copies   |
|  - Feature-gated Tailnet Gateway (v0.3)   |   |  - `mcpgear brief` orchestrator view   |
+===========================================+   +========================================+
```

---

## 3. Plane 1: Control Plane (Trust Root, Mandatory Bindings & 3-Way Merge)

### 3.1 Strict Separation of Trust Root, Git Config, Runtime & Materialized Output

```text
# 1. MACHINE-LOCAL TRUST ROOT (NEVER in Git)
/etc/mcpgear/machine.toml                  # REQUIRED (root-owned, 0644/0600) for `dev-headless` & `ci`
~/.local/state/mcpgear/machine.toml        # Personal laptops (0600); startup hash tracked by mcpgeard

# 2. GIT-SYNCED DECLARATIVE CONFIG REPO (Zero secrets — NOTE: stdio commands run code; must be pinned locally)
~/.config/mcpgear/
├── mcpgear.yaml                           # Server catalog, defaults, tool allow/deny rules
├── profiles/
│   ├── base.yaml                          # Composable bundles
│   ├── frontend.yaml
│   └── backend.yaml
├── machines/
│   ├── macbook.yaml                       # Non-security host prefs (can ONLY narrow machine.toml)
│   ├── mini-1.yaml
│   └── mini-2.yaml
├── locks/                                 # v0.2: Per-server SSH-signed catalog locks
│   ├── linear.json
│   └── github.json
└── local.override.yaml                    # .gitignored — narrow-only ephemeral toggles

# 3. RUNTIME SOCKETS (Sandbox-safe fixed path — avoids sandbox $TMPDIR overrides)
~/.local/state/mcpgear/run/                # Mode 0700 (short path; macOS alt: confstr user temp dir)
├── data.sock                              # Mode 0600 — proxy, call, status, brief
└── control.sock                           # v0.2: Mode 0600 — triggers OS human-presence dialogs only

# 4. PERSISTENT LOCAL STATE (NEVER in Git; mode 0700)
~/.local/state/mcpgear/
├── managed-state.json                     # Ownership ledger + pre-write journal
├── approvals.json                         # v0.1: Machine-local catalog cache & approved descriptor hashes
├── oauth-tokens.json                      # OAuth tokens (0600), or only a marker once they are in the macOS keychain
└── audit.jsonl                            # Caller PID/ancestry, cwd, server, tool, decision, latency

# 5. MATERIALIZED MODE B CATALOG (Plain POSIX files, no FUSE)
~/.mcpgear/
└── servers/<server-id>/
    ├── TOOLS.md                           # Never named SKILL.md (prevents Codex multi-level double-loading)
    ├── manifest.json                      # Approved/cached metadata & digest
    └── schema/<tool>.json                 # Preflight reference schema (daemon validates authoritatively)
```

### 3.2 Machine-Local Trust Root & Mandatory Bindings (`machine.toml`)

Security decisions derive strictly from `machine.toml`, **never** from Git-synced files:

- **Headless / CI Hard Requirement:** For `trust_tier = "dev-headless"` or `"ci"`, `/etc/mcpgear/machine.toml` **must** exist and be root-owned (non-writable by the agent UID); `mcpgeard` refuses to start otherwise.
- **Personal Host Tamper Guard:** On `trust_tier = "personal"`, `mcpgeard` hashes `machine.toml` at startup. Any runtime edit that **widens** policy (adds credential classes, widens bindings, adds brokers) is held pending OS human-presence approval (v0.2) or requires an explicit daemon restart by the human (v0.1); narrowing edits apply immediately.
- **Mandatory `[bindings.<server>]`:** Every credential-bearing server (static `secret_ref` OR OAuth) AND every stdio server **must** have an explicit machine-local binding pinning its allowed destination/executable and allowed `secret_ref`s. Git can only *narrow* an approved binding—never redirect a secret to a new URL, swap a broker key, or execute an unapproved binary/arg set!

```toml
schema_version = 1
machine_id = "mini-1"
trust_tier = "dev-headless"                # personal | dev-headless | ci
max_credential_classes = ["public", "dev"] # Hard ceiling; Git overlays can ONLY narrow this
headless = true
lock_write = false

# v0.2: SSH public keys authorized to sign locks/*.json for headless hosts
approver_keys = [
  "ssh-ed25519 AAAA... maintainer@macbook"
]

# Secret broker aliases: absolute/expanded argv[0], fixed argv template, zero shell invocation
[secret_brokers.op-dev]
argv = ["/usr/local/bin/op-dev-run", "read", "op://dev/{key}/credential"]
key_pattern = "^[A-Za-z0-9_-]{1,64}$"
timeout_ms = 5000
max_output_bytes = 8192
# optional: binary_sha256 = "<hex>"

# Explicit allowlist for env:// references (never configurable from Git or workspace)
[env_allowlist]
vars = []

# Opt-in orchestrator-specific extra adapter paths (keeps core T3-independent)
[adapters.antigravity]
extra_config_paths = []

# MANDATORY binding for every credential-bearing or stdio server
[bindings.sentry-dev]
credential_class = "dev"
canonical_origin = "https://mcp.sentry.dev"
allowed_secret_refs = ["exec://op-dev/sentry_dev_token"]

[bindings.playwright]
credential_class = "public"
# Local approval of effective stdio launch descriptor (Git cannot silently swap args/binary)
command = "/opt/homebrew/bin/npx"
argv = ["-y", "@playwright/mcp@0.0.42"]
# optional: command_sha256 = "<hex>"

# v0.2 OAuth binding example (pins issuer, origin, resource & exact dev account/tenant)
[bindings.linear]
credential_class = "dev"
issuer = "https://linear.app"
canonical_origin = "https://mcp.linear.app"
resource = "https://mcp.linear.app/mcp"
expected_identity = { account_id = "dev-bot@dev-tenant.example.com" }
```

### 3.3 Declarative Catalog (`mcpgear.yaml`)

> Note: Uses domain-neutral `apiVersion: mcpgear/v1alpha1`. Stdio commands execute local code under the daemon UID and therefore require a matching `[bindings.<server>]` entry in `machine.toml`.

```yaml
apiVersion: mcpgear/v1alpha1
defaults:
  expose: native                   # Safer default for write-capable servers
  proxy: uds                       # uds (default) | loopback-http (opt-in)
  credential_class: personal       # Monotonic fail-closed default
  catalog_integrity: warn          # off | warn | enforce (enforced via signed locks in v0.2)
  idle_timeout: "5m"               # Opt-in stateless stdio reaper TTL

servers:
  playwright:
    description: "Interactive browser automation"
    transport:
      type: stdio
      command: "/opt/homebrew/bin/npx"
      args: ["-y", "@playwright/mcp@0.0.42"]
      lifecycle: stateful          # Default for unknown stdio servers; kept alive per native session
    auth:
      type: none
    credential_class: public       # Describes credentials only — NOT OS subprocess sandboxing
    expose: native
    providers:
      include: [claude, codex, antigravity]

  sentry-dev:
    description: "Sentry staging/dev error telemetry"
    transport:
      type: http
      url: "https://mcp.sentry.dev/mcp"
    auth:
      type: bearer
      secret_ref: "exec://op-dev/sentry_dev_token"
    credential_class: dev
    expose: folder
    tools:
      # v0.1 Mode B is ALLOWLIST-ONLY (ignores upstream annotations; unlisted tools are denied)
      allow: ["list_issues", "get_issue", "get_trace"]
      # v0.2 adds `policy: { default: from_annotations, ... }` backed by signed locks + human-presence confirm
```

### 3.4 Effective Resolution Precedence & Monotonic Policy Gate

Configuration merges deterministically under strict **narrow-only** invariants:

1. **Trust Root & Mandatory Bindings:** `/etc/mcpgear/machine.toml` or `~/.local/state/mcpgear/machine.toml`. If any Git layer attempts to widen `max_credential_classes` or reference an unbound `secret_ref`, origin, or stdio descriptor, `mcpgeard` refuses that server (or refuses to start on ceiling conflict).
2. **Catalog Base:** `mcpgear.yaml` (`defaults` -> `servers.<id>`).
3. **Profiles:** Active `profiles/*.yaml` (selection within machine-approved bindings).
4. **Machine Git Overlay:** `machines/<machine-id>.yaml` (can disable servers, raise `credential_class`, narrow tool allowlists).
5. **Local Override:** `local.override.yaml` (gitignored, **narrow-only**: `mcpgear off <id>` disables servers; any widening edit stays pending until human-approved).
6. **Workspace Overlay (`.mcpgear.yaml` — Narrow-Only Intersection):**
   - Workspace overlays may **only narrow** (intersect active profiles, disable servers, remove tools from allowlists / add denies)—they can never enable additional servers or define `transport`/`url`/`command`/`args`/`env`/`auth`/`secret_ref`.
   - The shared resolver canonicalizes the caller's directory and accumulates restrictions from the nearest checkout root to that directory. Proxy attach, reconnects, tool listing and dispatch use the same context. A missing CWD selects only global servers.
   - Human-approved `add --repo` records a `repo_only` marker in the user catalog and a matching machine-local `bindings.<id>.repo` grant. It pins the canonical checkout root and an identity derived from root and Git marker metadata, including worktree file contents. The resolver excludes incomplete pairs. Server IDs are machine-wide unique, and the descriptor digest includes the identity for scoped locks and caches. Checkout files never supply trusted execution definitions.
   - Explicit project sync targets only grants for the selected checkout, names the proxy through PATH, and persists separate ownership under `project-<identity>.json` in the machine state directory. The global sync and rollback paths do not walk checkouts.
   - Project sync and rollback preflight all selected providers before applying changes. Each changed ownership record is saved after its provider, including metadata-only cleanup. File and ownership writes are separate. A later failure leaves earlier writes in place. See the [CLI recovery guide](../README.md#keep-mcp-servers-local-to-a-git-checkout) for status and retry semantics.

**Monotonic Credential-Class Lattice:** `public < dev < personal < prod`.
- Overlays may only **raise** a server's `credential_class`, never lower it.
- Policy and binding verification run **at runtime inside `mcpgeard` before every dispatch** for both Native and Mode B calls.
- **`proxy: direct` / `exec-env` Removed from v0.1:** Passing arbitrary `-- <cmd>` to a secret-injecting wrapper would allow `mcpgear exec-env <server> -- printenv`. Dropped from v0.1; if ever added later, it may only execute the binding-pinned command directly, never over `data.sock`, and only after human-presence authorization.
- **`keychain://` Scoping:** Restricted strictly to an `mcpgear`-owned Keychain service prefix (`io.permissionlabs.mcpgear.<machine_id>`). Provisioning (`mcpgear secret set`) requires human presence.

### 3.5 Provider Adapters, Concurrency & Ownership-Safe 3-Way Merge

Provider adapters are **versioned and fixture-tested** in Phase 0 against live client releases:

| Provider | Scopes & Paths | Format | Native Entry & Disable Semantics | Skill Discovery Path | Known Quirks & Guardrails |
|---|---|---|---|---|---|
| **Claude Code** | User: `~/.claude.json` (`mcpServers`); Local: `~/.claude.json` (`projects[<path>].mcpServers`); Project: `<repo>/.mcp.json` (not written by default) | JSON | `type: "stdio"`, absolute `command`, `args` (remote uses `type: "http"`). Project rejection lives in `.claude/settings*.json` / `projects` (`disabledMcpjsonServers`), **not** `.mcp.json`. | `~/.claude/skills/<name>/SKILL.md` (1 level deep) | Local > project > user scope precedence: `mcpgear doctor` detects `.mcp.json` shadowing. Concurrent writes by running Claude sessions can lose direct `~/.claude.json` updates. |
| **Codex CLI** | `$CODEX_HOME/config.toml` (default `~/.codex/config.toml`); trusted project `.codex/config.toml` | TOML | `[mcp_servers.<id>]` with `command`, `args`, `enabled`, `enabled_tools`, `disabled_tools`. | `~/.agents/skills/<name>/SKILL.md` (legacy `~/.codex/skills` version-gated) | Maps denied tools into `disabled_tools` for defense-in-depth. Treats Codex UI `enabled = false` flips as user preference adoption rather than a blocking conflict. |
| **Antigravity** | Standalone: `~/.gemini/config/mcp_config.json`, workspace `.agents/mcp_config.json`. *(Exact paths verified in Phase 0 fixture spike.)* | JSON | `mcpServers.<id>` with `command`, `args`, `disabled` (remote uses `serverUrl`, never `httpUrl`). | `~/.gemini/config/skills/<name>/SKILL.md` *(verify in Phase 0)* | **T3-managed Antigravity** (`~/.t3/userdata/providers/antigravity/<hash>/config/mcp_config.json`) is a separate opt-in adapter configured via `machine.toml` `extra_config_paths` or explicit instance ID—never blind globbing in core. |

#### Preferred Write Strategy & Quiescence Requirement

Because running Claude Code processes rewrite `~/.claude.json` from memory without cooperating with external locks:

1. **Preferred (Zero Mixed-State Contention — Evaluated First in Phase 0):** Emit an `mcpgear`-owned **local plugin bundle / dedicated MCP config** (e.g., Claude `--mcp-config` / plugin, Codex `.codex-plugin/plugin.json` / `.claude-plugin/plugin.json`) or use official provider write CLIs (`claude mcp add-json`, `codex mcp add`) where concurrency guarantees hold. Never force `--strict-mcp-config` automatically.
2. **Direct Mixed-State Edit Fallback (Quiescence Required):** When editing `~/.claude.json` or `~/.codex/config.toml` directly:
   - Require a quiescent provider process by default (including on rollback) unless explicitly overridden, because a post-write reread cannot prevent an in-memory overwrite by an already-running session.
   - Resolve symlinks via `realpath` before replacing and preserve original file mode, owner, and xattrs.
   - Render **absolute binary paths** (e.g., `/opt/homebrew/bin/mcpgear`) for GUI-launched agents.

#### Complete Semantic 3-Way Merge Truth Table & Recovery

Comparisons use **semantically normalized JSON/TOML** (and Rust `toml_edit` CST for TOML comment preservation). Unmanaged pre-existing IDs remain unowned even if identical in value; `--force <server>` targets only a named managed key and never overwrites unmanaged keys.

| `Base` (Ledger) | `Theirs` (On Disk) | `Ours` (Desired) | Action |
|---|---|---|---|
| Absent | Absent | Absent | No-op |
| Absent | Absent | Present | Insert `Ours` and record ownership |
| Absent | Present | Absent | Untouched (unmanaged entry) |
| Absent | Present | Present | **Collision (Unmanaged):** Refuse; require explicit `mcpgear adopt <server>` |
| Present | Absent | Absent | Remove stale ownership entry from ledger |
| Present | Absent | Present | External deletion drift -> preserve deletion and report (`--force <server>` to recreate) |
| Present | Equals `Base` | Present | Update to `Ours` (no-op if `Ours == Theirs`) |
| Present | Equals `Base` | Absent | Delete managed entry and remove from ledger |
| Present | Changed | Equals `Base` | Preserve external edit and report drift |
| Present | Equals `Ours` | Present | No-op; update ledger to `Ours` |
| Present | Changed | Changed (`!= Theirs`) | **3-Way Conflict:** Abort write for target, print redacted diff |

- **Crash-Safe Recovery & No Whole-File Backups:** Never copy whole provider config files (could duplicate unrelated secrets). Before replacement, journal durable intent (`target_fingerprint`, old owned block, new owned block — excluding any credential-bearing adopted fields), perform atomic replacement, then commit ledger. Incomplete generations reconcile on next run (reporting explicit conflict if disk matches neither recorded generation).
- **Rollback Staging:** In **v0.1**, `mcpgear rollback` cleanly removes all `mcpgear`-owned entries (restoring non-`mcpgear` state safely). Full inverse 3-way rollback across prior generations ships in **v0.2**.

---

## 4. Plane 2: Auth, Transport & Daemon Lifecycle (`mcpgeard`)

### 4.1 Daemon Activation, Sandbox-Safe Sockets & Hard-Kill Cleanup

- **v0.1 Activation Contract:** Explicit `mcpgear daemon start` (plus `launchd` `Sockets` / `systemd --user` `.socket` activation + optional idle self-exit with in-flight request drain in v0.2). When stopped, `mcpgear proxy` and `mcpgear call` fail fast with an actionable error.
- **Sandbox-Safe Socket Path:** Agent sandboxes frequently override `$TMPDIR`. `mcpgeard` binds a fixed private path `~/.local/state/mcpgear/run/data.sock` (dir `0700`, socket `0600`, peer UID verified via `SO_PEERCRED`/`LOCAL_PEERCRED`; macOS fallback via `confstr(_CS_DARWIN_USER_TEMP_DIR)` if path length nears `SUN_LEN`). `mcpgear doctor` prints the exact `allowUnixSockets` entry needed for sandboxed agents.
- **v0.2 Control Socket (`control.sock`):** Added in v0.2 solely to separate protocol traffic and trigger OS human-presence approval dialogs—never relied upon alone as a security boundary against same-UID callers.
- **Stale Socket & Framing:** Under a startup lock, verify path type/ownership and probe for a live listener before unlinking stale sockets. Length-prefixed JSON-RPC framing with max message size and backpressure limits.
- **Hard-Kill Descendant Containment:** On downstream EOF, reap stdio children cleanly (`SIGTERM` -> grace -> `SIGKILL`). Because `PR_SET_PDEATHSIG` and process groups alone can miss wrapper grandchildren on `SIGKILL`, Linux uses `systemd --user` transient scopes (cgroup containment) and macOS uses launchd job/process-group containment—explicitly tested against daemon `SIGKILL`, `npx` grandchildren, and half-open pipes.

### 4.2 Per-Connection Session Isolation, Circuit-Breaker State Machine & Stdio Lifecycle

**Critical Invariant:** Native `mcpgear proxy` connections **never** share a single upstream MCP `initialize` session.

| Layer | Shared Across Clients? | Isolation & Resource Rule |
|---|---|---|
| OAuth token cache & single-flight refresh (v0.2) | **Yes** (keyed by refresh-token family record) | Bound to exact `(issuer, resource, client, account, grant)` |
| Underlying TLS / HTTP transport pool | **Yes** (compatible security settings only) | Keep-alive pooling only; no MCP session sharing |
| Native stdio MCP child process | **No** (1 process per downstream connection) | Default `lifecycle: stateful`; scrubbed minimal env (`PATH`, `HOME`, `LANG`, `TMPDIR`) + server's bound secrets only |
| Mode B stateless stdio session pool | **Yes, daemon-owned** keyed by `(server, binding)` | Avoids cold-starting `npx` on every `mcpgear call`; opt-in `lifecycle: stateless` only, reaped after `idle_timeout` |
| Streamable HTTP MCP session | **No** (1 session per downstream connection) | Own negotiated protocol revision, `Mcp-Session-Id`, subscriptions, stream cursors |

#### Protocol Revisions & Server-to-Client Routing
- **Phase 0 / v0.1 Handshake-Era Path (`2025-11-25`, tools-only default):** Freeze advertised capabilities per downstream connection. Bind `roots/list`, `sampling/createMessage`, and `elicitation/create` strictly to the originating downstream connection and advertise them only when both sides support them. Track request IDs, progress tokens, and cancellations per session and direction; never fan out server-to-client requests.
- **Stateless-Core Revision (`2026-07-28`):** Handled as a distinct transport path (`server/discover`, per-request metadata, cache semantics, opt-in notification streams; no `initialize` or `Mcp-Session-Id`).

#### Circuit-Breaker Proxy State Machine (Fixing Antigravity Startup & Host Caching)

To prevent a broken/unauthenticated MCP from hanging host startup **without** stranding hosts that cache their first `tools/list` on a health-only tool:

1. **Immediate Degraded Trip (Fail-Fast Only on Definite Failures):** Trip immediately ONLY on definite failure states (`auth_required`, `store_locked`, policy blocked, connection refused, child process exit). When a healthy server is legitimately cold-starting (e.g., `npx`), wait up to a **per-host startup budget measured in Phase 0** rather than tripping a fixed 2.5s timeout prematurely.
2. **Proxy-Owned `initialize` Negotiation:** When entering degraded mode, `mcpgear proxy` negotiates a pinned `protocolVersion` directly with the host and advertises capabilities (`tools`, `listChanged: true`) derived from the local approved/cached catalog. *(Limitation documented: upstream `instructions` cannot be injected retroactively after `initialize`.)*
3. **Cached Catalog First (Prevents Health-Only Lock-In):**
   - If a locally approved/cached tool catalog exists for the server (`approvals.json` in v0.1, signed `locks/<server>.json` in v0.2), degraded mode serves that **cached tool catalog** plus the reserved **`mcpgear_health`** tool. Any call to a cached tool fails fast with a structured `unavailable` error (`{state, since, human_action}`) rather than hanging; once upstream recovers, calls succeed immediately **even on hosts that never process `notifications/tools/list_changed`**.
   - Fall back to `mcpgear_health`-only mode **only** for cold, never-cached sessions, with an explicit restart notice once recovered.
4. **Reserved Health Tool (`mcpgear_health`):**
   - Single reserved name `mcpgear_health` (hosts already namespace by server ID; upstream tools starting with `mcpgear_` are rejected; excluded from catalog lock comparison).
   - Returns structured `{state, since, retry_after_s, human_action}` where `human_action` is addressed to the human (*"Ask the user to..."*, never an agent-runnable auth command).
   - Each call triggers at most **one** upstream probe per backoff window (prevents looping agents from hammering upstream servers or IdPs).
5. **Generation Safety:** Serialize upstream boot per downstream connection, publish verified catalogs atomically, and discard late completions from invalidated generations.
6. **Daemon Loss (Host-Side Proxy Process):** Hosts do not restart an MCP process mid-session, so `mcpgear proxy` survives losing `mcpgeard` (upgrade, stop, crash) and reconnects when the next request arrives. `mcpgeard` runs the upstream `initialize` per connection, so nothing is replayed; a stateful upstream starts over.
   - A request of which the lost daemon may have received any byte gets JSON-RPC error `-32010` and is **never re-sent**, because the tool call may have had side effects. Only a request of which no byte was written is sent on the new connection. A truncated reply is dropped, not forwarded.
   - The auto-started daemon is re-parented (`setsid` + second `fork`), so a host that kills its session's process tree (by parent PID, process group or session) does not take down every other session's connection.
7. **OAuth Token Expiry on Open Proxies:** Access tokens often live for minutes while a proxy connection lives as long as the agent session. `mcpgeard` puts a current token on the HTTP session before each `tools/list` and `tools/call`, and again right before a call is dispatched. If the upstream still answers 401 to a catalog read, it refreshes, reconnects, and repeats that read once. A 401 on a dispatched `tools/call` renews the connection for the next request, but the call itself is never sent again. Forced refreshes are limited to one per 15 seconds per connection, and after a failed refresh all connections to that server wait 15 seconds; when refreshing does not help, the server is reported as `auth_required`.

#### Transparent Stdio Reaping Contract (`lifecycle: stateless | stateful`)
- **Default:** Unknown stdio servers default to `lifecycle: stateful` (kept alive for the lifetime of the open native connection; reaped on downstream EOF; if an explicit `session_idle_timeout` fires, it visibly terminates the session rather than silently respawning).
- **Opt-In Reaping (`lifecycle: stateless`):** Permitted only when there are no outstanding calls, reverse RPCs, subscriptions, or reliance on unsolicited notifications. Dispatch and reaping serialize under one session owner. Either pipe closing terminates the generation, fails pending requests once (never silently replaying writes with unknown outcomes), discards late replies/events, and reinitializes + revalidates before serving new calls.
- **Mode B Stdio Rule:** Mode B rejects servers that require retained cross-call state or unsupported reverse RPCs, and uses a daemon-owned pooled session per `(server, binding)` for `lifecycle: stateless` servers so CLI calls stay fast without leaking idle memory.

### 4.3 Credential Store Unlock Matrix (macOS & Linux, Interactive vs. Headless)

`mcpgear doctor` executes credential checks **inside `mcpgeard`'s own daemon context** and distinguishes `store_locked`, `store_unavailable`, `auth_required`, and `upstream_rejected`. Write availability is verified before interactive enrollment, and login succeeds only after durable commit.

| Host / Startup Context | Baseline Credential Store | Known Failure Mode | Supported Unattended Strategy |
|---|---|---|---|
| **macOS Laptop (Aqua GUI)** | macOS login keychain. OAuth tokens: one item readable only by the `mcpgear` build that wrote it ([token storage](TOKEN_STORAGE.md)) | Keychain auto-lock; one approval after a binary update (`mcpgear auth unlock`) | Login keychain in the Aqua session. The Data Protection keychain needs a provisioned entitlement that release binaries do not have |
| **macOS Headless Mini (SSH / `launchd`)** | **Baseline:** Provisioned `exec://` dev broker | Standard LaunchAgent lacks Aqua session; login keychain locked (`errSecInteractionNotAllowed`) | `exec://` dev broker is the unattended baseline; dedicated unlocked macOS keychain support is conditional on daemon-context cold-boot/restart fixtures (never put login-keychain password in plist) |
| **Linux Desktop (D-Bus)** | Secret Service (`org.freedesktop.secrets`) | Locked keyring after idle | Standard desktop keyring unlock |
| **Linux Headless (`systemd --user` linger)** | **Baseline:** Provisioned `exec://` dev broker | Lingering does **not** unlock Secret Service | `exec://` dev broker (recommended) or `age` vault with explicit key-owner contract (documented honestly as same-disk obfuscation, not same-UID compromise defense) |

### 4.4 Unified OAuth 2.1 Engine & Headless Relay *(Target v0.2)*

- **Protocol Support:** OAuth 2.1 + mandatory PKCE (`S256`), RFC 9728 Protected Resource Metadata (including path-bearing resources), RFC 8414 AS Metadata, **Client ID Metadata Documents (CIMD)**, plus legacy RFC 7591 DCR and pre-registered static clients where required.
- **Typed Compiled-In Quirk Registry (`registry/oauth-quirks.toml`):** Versioned, strictly typed protocol flags (rejecting unknown fields; compiled into the binary, meaning updates ship with a release). Endpoint overrides, identity verification, and credential routing remain strictly under `machine.toml`.
- **One-Shot Auth Walkthrough:** `mcpgear auth login --all [--headless]` (gated by OS human-presence check on interactive hosts).
- **Refresh-Token Family Serialization:** One stable stored record per refresh-token family (shared across server aliases). Refresh, reauthorization, and revocation serialize and commit by record generation (preventing stale refreshes from overwriting newer grants; crashes between issuer rotation and durable commit recover via reauthorization).
- **Audience Binding & Exact Identity Verification:** Every OAuth token is bound to its approved `issuer`, `canonical_origin`, and RFC 8707 `resource`, and verified post-login against `expected_identity` (requiring exact account/tenant ID where a domain spans both personal and dev identities). Mismatches trigger immediate revocation and deletion.
- **Headless OAuth Relay Order:** (1) RFC 8628 Device Auth -> (2) SSH `-L` loopback forward (worker binds callback first, confirms forward, keeps PKCE `code_verifier` local, sends `prompt=select_account`) -> (3) interactive stdin paste-back (never CLI `argv`). Single-use, short-lived transaction bound to `(state, verifier, issuer, client, resource, exact_redirect_uri, daemon_instance)`.

### 4.5 Multi-Device Auth Topology: Option A (Default) + Option B (Phase 3 Opt-In)

- **Option A — Machine-Local `mcpgeard` + Headless OAuth Relay (Default — v0.1 / v0.2):** Isolated credential store and failure domain per machine.
- **Option B — Tailnet / Shared Dev Gateway (Phase 3 Opt-In, Cargo Feature `tailnet-gateway`):**
  - Kept on the Phase 3 roadmap for multi-host T3 and shared dev worker pools (not compiled into v0.1 binaries).
  - **Hardened Invariants:**
    - Peer identity authenticated strictly via `tsnet` / Tailscale LocalAPI `WhoIs` on the actual connection—never source IP or caller-supplied headers; deny on failed/ambiguous lookup.
    - Hub's own `machine.toml` ceiling must be at most `dev` (`personal`/`prod` structurally unexportable).
    - Non-Git machine-local per-peer, per-tool allowlists (**read-only by default**; `confirm`-tier tools cannot be exported).
    - Export only approved dev tool calls and filtered discovery—no reverse RPCs, control operations, or credential material.
    - Per-peer rate/resource limits, dispatch-time reauthorization (revoked peers cut off immediately on live connections), egress Secret Scrubber, and per-peer audit attribution.

---

## 5. Plane 3: Hybrid Exposure Plane (Native + FUSE-Free Folder/CLI + Skills)

### 5.1 Relationship to `openai/mcpfs` & Anthropic Patterns

`mcpgear` combines three complementary ideas without Linux FUSE or macOS kernel extensions:
1. **`openai/mcpfs` (Experimental Rust Demo):** Exposes MCP tools as Unix commands and resources as readable files via Linux FUSE/virtio-fs—great CLI ergonomics, but requires kernel FUSE and lacks multi-provider sync, auth, or trust ceilings.
2. **Anthropic Agent Skills (`SKILL.md`):** Flat folders with concise frontmatter for progressive discovery across agents.
3. **Anthropic "Code Execution with MCP":** Local script/code execution to filter large payloads and chain calls without bouncing raw JSON through LLM turns (`mcpgear call` pipes in v0.1; optional `mcpgear codegen --lang py|ts` in Phase 3).

### 5.2 Mode B Permission Model & Sandbox Matrix

Moving tools from Native MCP to Bash (`mcpgear call ...`) bypasses native per-tool MCP prompts. `mcpgear` addresses this progressively:

- **v0.1 (Lean & Safe — Allowlist-Only):** Mode B **ignores upstream `annotations`** completely and executes **only** tools explicitly listed in `tools.allow` (approved by the human in config + local binding); all other tools are denied (exit `3`). This avoids shipping half-built approval flows while keeping v0.1 rock-solid.
- **v0.2 (Signed Locks + OS Human-Presence `confirm` + Hooks):** Adds annotation-informed risk tiers backed by SSH-signed `locks/*.json`, `confirm`-tier tickets (exit `7`) resolved via OS human-presence dialogs (on headless hosts `confirm` degrades to `deny`), plus Claude `PreToolUse` / Codex `hooks.json` helpers and `mcpgear permissions export`.
- **Agent Sandbox Matrix (Verified by `mcpgear doctor`):**

| Agent / Sandbox Mode | `data.sock` Reachable by Default? | Required Configuration | Security Meaning |
|---|---|---|---|
| **Claude Code (Seatbelt / OS sandbox)** | Blocked unless socket allowed | Explicit `sandbox.network.allowUnixSockets` entry for `~/.local/state/mcpgear/run/data.sock` (printed by `mcpgear doctor`) | **Explicit grant:** Allowing `data.sock` gives the sandboxed agent the daemon's network capabilities for permitted servers |
| **Codex CLI (`workspace-write`, `network_access=false`)** | Blocked by sandbox policy | Explicit sandbox allowance or Native MCP (`expose: native`) | Network-isolated agent cannot reach external APIs via Mode B unless explicitly opted in |
| **Antigravity (unsandboxed / host shell)** | Reachable by same-UID processes | None | Subject to `mcpgeard` bindings, allowlist/policy gate, scrubber, and audit log |

### 5.3 Flat Per-Server Skill Registration (Agent Skills Spec Compliant)

- **Flat Per-Server Skills:** Generate one flat skill per enabled Mode B server (`<skills-dir>/mcpgear-<server>/SKILL.md`).
- **Strict Frontmatter Compliance:** `name` matches parent directory (`mcpgear-<server>`, lowercase + hyphens, `<= 64` chars); `description <= 1024` chars generated **strictly from the human-written Git `description` + fixed template** (never from untrusted upstream `instructions`); zero extra frontmatter keys.
- **Provenance & Guardrail Placement:** Place `<!-- generated by mcpgear; host=<machine_id>; gen=<hash>; do not edit -->` **after the closing `---`** of the YAML frontmatter (never before, which breaks parsers), followed by a 3-line guardrail block (exit codes `3`/`4`/`5`/`7` = stop and report; never self-approve or edit trust files).
- **No Nested `SKILL.md`:** Reference docs in `~/.mcpgear/servers/<id>/` are named `TOOLS.md` (never `SKILL.md`).
- **Copy, Don't Symlink:** Avoids cross-agent symlink inconsistencies and lets `mcpgear doctor` catch foreign-host skills leaked via synced `~/.claude/skills` buckets.

### 5.4 Typed Mode B CLI Contract & Safe Orchestrator Handoff (`brief`)

- **Input Contract:**
  - **v0.1 Canonical Input:** JSON via `--json '<object>'` or `--stdin` (**recommend `--stdin` for sensitive args**, since `--json` is visible in `ps`). Scalar `--flag value` sugar moves to v0.2.
  - Daemon validates arguments against the approved/cached schema dialect (bounded `$ref` depth and validation limits) before dispatch. **Exit `2` guarantees zero upstream dispatch** and prints a bounded minimal schema hint on `stderr`.
- **Output Contract (`stdout` clean, diagnostics strictly `stderr`):**
  - Default stdout: prints `structuredContent` as JSON if present, else joins text content items (**ANSI/OSC escape sequences stripped**).
  - **Built-in Context Shaping:**
    - `--fields <a,b,c>`: deterministic projection over structured JSON objects or arrays of objects (explicit rules for missing fields and `null`; rejected cleanly on unstructured text).
    - `--max-bytes <N>` (minimum budget reserved for truncation metadata) + `--compact`: **scrubs secrets BEFORE truncation** (prevents partial-secret prefix leaks), truncates text strictly at a UTF-8 codepoint boundary, and represents structured JSON overflow as valid JSON metadata pointing to a private `0600` TTL-expiring, redacted spill file (cleaned on expiry and daemon restart).
  - `--envelope` (always valid versioned JSON even on overflow), `--raw`, `resources`/`read`, and binary blob spill files ship in **v0.2**.
  - On post-dispatch output/transport errors, report whether upstream execution outcome is known or unknown so callers never blindly duplicate mutating writes.
- **Orchestrator Discovery & Child Handoff (`mcpgear brief [--for <agent>] [--server <id>] [--json | --markdown]`):**
  - **Zero Probing:** Reads config + cached health timestamp only—never spawns stdio children or hits upstream networks.
  - **Prompt-Injection Safe:** Tool names validated against `^[A-Za-z0-9_.-]{1,64}$` (invalid names dropped); **zero upstream tool/server descriptions** (uses only single-line human Git `description`, markdown/backticks stripped); markdown output wrapped in a fenced data block.
  - **Bounded & Cross-Vendor Safe:** Hard default cap `~2 KB` (`--server` filter for detail); omits URLs, account identities, trust tier, and bindings (only server ID, exposure mode, and invocation hint); stamped `host=<machine_id> gen=<hash>` so remote/T3 child agents know to re-run `mcpgear brief` locally.
  - **Degraded / Blocked / Native Semantics:** Degraded servers show `unavailable: <state>` (*"do not retry; report to human"*, no runnable remediation command); `policy_blocked` servers are **omitted** (count only); native servers explicitly note they exist only if the child's host loaded them; every brief opens with a **3-line guardrail preamble** (delivering `AGENTS.md` guardrails directly into every orchestrated session!).
- **Unified Semantic Exit Codes:**
  - `0`: Success
  - `1`: Tool executed and returned MCP `isError: true`
  - `2`: Invalid arguments / schema validation error (guaranteed no dispatch; bounded schema hint on `stderr`)
  - `3`: Policy blocked (credential class ceiling or tool not in allowlist / denied)
  - `4`: Auth / secret store unavailable or locked (v0.1: unlock store / fix broker; v0.2: human `mcpgear auth login <server>`)
  - `5`: Catalog integrity mismatch (v0.2: signed lock drift)
  - `6`: Upstream transport / RPC / timeout failure (reports known/unknown write outcome)
  - `7`: Human confirmation required (v0.2: `confirm`-tier tool ticket)

### 5.5 Catalog Integrity Pinning (`approvals.json` in v0.1 -> Signed `locks/<server>.json` in v0.2)

- **v0.1 Local Baseline (`~/.local/state/mcpgear/approvals.json`, outside Git):** Stores locally approved server descriptor hashes and last-seen catalogs for circuit-breaker degraded-mode serving; Mode B remains strictly **allowlist-only** regardless of upstream annotations.
- **v0.2 Shared Signed Lockfiles (`locks/<server>.json`):**
  - Per-server canonical sorted JSON (minimizes cross-host conflicts; note concurrent updates to the same server lock still merge via Git).
  - Signed with SSH keys (`ssh-keygen -Y sign`) and verified against `approver_keys` in `machine.toml`; headless hosts accept **only** valid signed lock entries (defeating agent or compromised-branch edits to `locks/*.json`).
  - Covers `name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`, server `instructions`, prompts, and resources (plus account-context variants `locks/<server>.json#variant=<hash>`).
  - **Mode Semantics:** Under `enforce`, unapproved new tools stay hidden and changed tools fail closed (exit `5`). Under `warn`, drift is logged and **only previously approved metadata text** is served to the model. Under `off`, catalog hashing is disabled while binding, credential-class, and tool allow/deny checks **remain mandatory**.

---

## 6. Security Model, Human-Presence Factor & Non-Goals

> **Trust Root:** Security decisions derive from (a) the machine-local, non-Git trust root (`machine.toml` — root-owned `/etc/mcpgear/machine.toml` on headless/CI hosts), (b) OS-backed human-presence approvals (v0.2), and (c) mandatory credential/executable bindings + post-login identity verification (v0.2). Git-synced manifests and workspace files may only *narrow* approved bindings and policies. `mcpgeard` acts as a credential-holding deputy for same-UID callers; `mcpgear` does **not** defend against same-UID malware, and granting a sandboxed agent access to `data.sock` grants it the daemon's network capabilities for permitted servers.

### 6.1 Human-Presence Factor *(v0.2 — Not Relying on TTY or Socket Split)*

Because same-UID agents can drive PTYs and connect to any `0600` user socket:
- **macOS Desktop:** `mcpgeard` triggers a native **LocalAuthentication** (Touch ID / system password) dialog showing the exact operation and redacted arguments.
- **Linux Desktop:** `polkit` authorization or an out-of-band desktop notification displaying a short-lived one-time code entered out of band.
- **Headless / CI Hosts:** Interactive human presence is unavailable; **`confirm` degrades to `deny`**, and lockfile approvals must carry a valid **SSH signature** from `approver_keys` produced on a personal host.
- **Ticket Binding:** Every confirmation ticket is single-use, TTL-bounded, and cryptographically bound to `(caller_session, operation, server, tool, canonical_args_digest, policy_generation)`. `mcpgear approve <ticket>` only *triggers* the OS dialog—never approves on its own.
- **Gated Operations (v0.2):** `approve`, `lock --approve`, `trust`, `sync --force`, `on` for non-public servers, `secret set`, and `auth login` on interactive hosts. *(In v0.1, `on` for non-public servers and `confirm` tickets are disabled so no half-built human gate is shipped.)*

### 6.2 Output Secret Scrubber (`core::redact`, Run in `mcpgeard` Egress Path)

- **Scope Matrix:**
  - **Exact-match scrubbing** (registered active secrets + rotated OAuth access/refresh tokens): applies to **all** daemon egress—tool success results, tool errors, proxy errors, child `stderr`, `--max-bytes` overflow files, `brief`, `status`, `doctor`, and `audit.jsonl`.
  - **Heuristic `Bearer` / JWT regexes:** apply **only** to errors, logs, and audit entries—**never** to successful tool results (avoids corrupting legitimate code/docs containing example tokens).
- **Correctness & Safety Rules:**
  - **Minimum secret length >= 12 chars:** Shorter secrets trigger a `validate` warning (or field suppression for untrusted diagnostic fields) rather than corrupting legitimate protocol/JSON output.
  - **JSON-Aware & Encodings:** Parse JSON payloads and scan decoded string values (catching `\/` and `\uXXXX` escapes), replacing in place with `[REDACTED:<server>]` so JSON remains valid; match base64 (all 3 byte alignments), URL-encoded, and hex forms with bounded pattern count and scan cost.
  - **Ordering & Streaming:** Scrub **before** `--max-bytes` truncation (no leaked secret prefixes). Maintain a `(max_secret_len - 1)` byte overlap across streaming chunks, SSE frames, and progress notifications.
  - **Honest Limits:** Uses `zeroize` on owned secret buffers, but cannot zeroize third-party HTTP library copies, OS crash dumps, binary media blobs, secrets never registered with `mcpgeard` (e.g., a filesystem MCP reading dotfiles), or a malicious upstream server deliberately exfiltrating a secret in an obfuscated encoding.

### 6.3 Explicit Non-Goals

- Defending against arbitrary same-UID malware on the host (use separate OS users or VMs for mutually untrusted local callers). Keeping OAuth tokens in the macOS keychain narrows what such a process can take away, not what it can do through `data.sock` ([token storage](TOKEN_STORAGE.md#what-it-does-not-stop)).
- Defending against indirect prompt injection inside dynamic **tool output payloads**.
- Replacing enterprise multi-tenant IAM gateways in v0.1–v0.2.

---

## 7. T3 Code Independence & Thin Integration Seam

`mcpgear` has **zero runtime dependency on T3 Code**. Optional IDE/orchestrator integration uses:

1. **Read-Only Data Socket (`data.sock`):** `status.list`, `brief` (safe for any local viewer/orchestrator).
2. **Human-Gated Control API (`control.sock`, v0.2, `mcpgear.v1.*`):** `server.toggle`, `auth.begin` / `auth.complete`, `approval.trigger`, `sync.run` (all mutating operations still trigger the OS human-presence factor).
3. **Stable Machine-Readable CLI (`--json`):** `mcpgear status --json`, `mcpgear brief --json`, `mcpgear doctor --json`, `mcpgear sync --dry-run --json`.
4. **Adapter Isolation:** T3-injected entries (`t3-code`) remain unowned and untouched; T3-managed Antigravity paths live strictly in opt-in `machine.toml` `extra_config_paths`.

---

## 8. Confirmed Stack (Rust) & Six-Crate Dependency Graph

**Confirmed Stack:** **Rust** (`PermissionLabs/mcpgear`, single static binary, `toml_edit` CST, `zeroize`, signed macOS universal + Linux release binaries with SHA-256 checksums/attestations + Homebrew tap).

### Acyclic Crate Dependency Graph

```text
                        ┌──────────────┐
                        │     cli      │  Composition root (arg parsing, UX, output formatting)
                        └──────┬───────┘
         ┌──────────────┬──────┴──────┬───────────────┐
         ▼              ▼             ▼               ▼
  ┌────────────┐ ┌────────────┐ ┌───────────┐ ┌───────────────┐
  │   daemon   │ │  adapters  │ │   auth    │ │  transports   │
  │ (mcpgeard) │ │ (claude,   │ │ (brokers, │ │ (stdio, http, │
  │            │ │  codex,    │ │  oauth,   │ │  gw client)   │
  │            │ │  antigr.)  │ │  quirks)  │ │               │
  └─────┬──────┘ └─────┬──────┘ └─────┬─────┘ └───────┬───────┘
        │              │              │               │
        └──────────────┴──────┬───────┴───────────────┘
                              ▼
                        ┌──────────────┐
                        │     core     │  Pure domain: policy lattice, bindings, 3-way merge,
                        │ (+ redact)   │  catalog digest, egress Secret Scrubber (`core::redact`)
                        └──────────────┘
```

- **Strict Boundaries:** `core` has zero provider SDK, `rmcp`, or network dependencies; `rmcp` types stay strictly inside `transports`/`daemon`. `transports` accepts a narrow auth request-decorator callback (never importing `auth` internals). Phase 3 Tailnet gateway ingress lives in `daemon` behind Cargo feature `tailnet-gateway` (not compiled into v0.1); outbound gateway client implements `UpstreamTransport`.
- **Two-Sided Maintenance:** Agent config/skill/hook updates live inside `crates/agent-adapters` (`claude.rs`, `codex.rs`, `antigravity.rs`) backed by versioned golden fixtures; MCP protocol/transport changes live inside `crates/transports`; declarative OAuth flags live in compiled-in `registry/oauth-quirks.toml` (updated via release).

---

## 9. Phased Delivery Roadmap (Lean & Hardened)

- **Phase 0 (Feasibility Spike — Can Start Immediately):**
  - Verify live config, skill loader, and native tool-prefix fixtures for current Claude Code, Codex CLI, and Antigravity builds (including Claude/Codex local plugin bundle viability and per-host startup latency budgets).
  - Verify `rmcp` per-connection proxy routing (`initialize`, `roots`, `notifications`, cancellation) and circuit-breaker cached-catalog recovery on Antigravity/Codex/Claude.
- **Phase 1 (v0.1 MVP — Lean, Ultra-Lightweight, Allowlist-Safe):**
  - Non-Git `machine.toml` (root-owned `/etc` required on `dev-headless`/`ci`, mandatory `[bindings.<server>]` for all secret-bearing and stdio servers).
  - 6-crate Rust workspace: `mcpgear init`, `validate`, `status`, `brief --json|--markdown`, `doctor` (daemon-context checks, `.mcp.json` shadow detection, exact `allowUnixSockets` output), `on`/`off` (`on` disabled for non-public servers in v0.1), `sync [--dry-run]`, `rollback` (removes `mcpgear`-owned entries), `uninstall`.
  - Semantic 3-way merge + journal for Claude Code, Codex CLI (`toml_edit`), and Antigravity (quiescence-checked for direct mixed-state edits).
  - `mcpgeard` on `~/.local/state/mcpgear/run/data.sock`: per-connection native sessions (stdio + streamable HTTP), circuit breaker (definite fail states + cached catalog + `mcpgear_health`), lazy stdio spawn + Mode B stateless pool + idle reaper, scrubbed child env, `core::redact` exact-match Secret Scrubber.
  - Static brokers: `exec://<alias>/<key>`, allowlisted `env://`, `keychain://` (macOS prefixed service).
  - **Mode B Allowlist-Only:** `mcpgear call` (`--json`/`--stdin`, `--fields`, `--max-bytes`, `--compact`, ANSI strip, exit codes `0`–`6`), flat per-server `SKILL.md` copies (provenance comment after `---`, guardrail block).
- **Phase 2 (v0.2 — Unified OAuth 2.1, Signed Locks & OS Human-Presence Approvals):**
  - OAuth 2.1 PKCE + RFC 9728 / CIMD / DCR + `oauth-quirks.toml` + `mcpgear auth login --all` + refresh-token family locking + exact `expected_identity` check + Headless OAuth Relay (RFC 8628 -> SSH `-L` -> stdin paste-back).
  - SSH-signed per-server `locks/<server>.json` (`approver_keys`) + `mcpgear diff` / `lock --approve`.
  - OS human-presence factor (macOS LocalAuthentication / Linux polkit) + `control.sock` + `confirm`-tier tickets (exit `7`) + `mcpgear approve` + Claude `PreToolUse` / Codex hooks + `mcpgear permissions export`.
  - Mode B extras: `--flag` scalar sugar, `--envelope`/`--raw`, `resources`/`read`, blob spill files (`0600` + TTL), `expose: both`, `profile use`, `trust <repo>`, full inverse 3-way rollback, `launchd`/`systemd` socket activation + idle daemon self-exit.
- **Phase 3 (v0.3 — Multi-Device Fleet & Ecosystem):**
  - Feature-gated **Option B Tailnet / Shared Dev Gateway** (`WhoIs` peer identity, hub ceiling `<= dev`, non-Git per-peer/per-tool read-only-by-default exports, scrubber & per-peer audit).
  - Optional `mcpgear codegen --lang py|ts` for Anthropic-style "Code execution with MCP" multi-call scripts.
  - Stabilized `mcpgear.v1` UDS API for optional T3 Code / IDE UI integration + additional adapters (Cursor, Windsurf, OpenCode, Gemini CLI).
