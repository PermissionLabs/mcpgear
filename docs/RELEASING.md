# Releasing `mcpgear`

This document describes the end-to-end release, Homebrew Tap, and crates.io publication workflow for `PermissionLabs/mcpgear`.

## 0.4.0 local candidate change log (unreleased)

The last published version, v0.3.3, lacks `--repo`. Keep the Homebrew formula,
release download examples and checksums on that version until a release exists.
Build from the [candidate checkout](../README.md#installation) for these changes.

- `add`, `remove`, `status`, `sync` and `rollback` gain `--repo <PATH>`. Grants
  bind to a checkout identity. Native project entries have separate ownership,
  and project sync and rollback expose JSON results for partial-write recovery.
  Preview rollback before switching back to an older binary.
- Global provider sync, adoption and rollback share a CLI module. Their flags,
  output fields and exit codes are unchanged.
- HTTP JSON, SSE and gateway replies require a complete UTF-8 body of at most
  16 MiB. A timeout, broken read and size violation have distinct errors. Error
  bodies are discarded for at most 250 ms or 64 KiB. Transport diagnostics omit upstream
  messages and field values. Rust users of `mcpgear-transports` should match
  status and RPC code, and use line and column for JSON errors when available.
  Never replay a dispatched write on a transport error.

- On interactive personal Macs, OAuth tokens move from `oauth-tokens.json` to the
  login keychain without a new login. Run `mcpgear auth unlock` once after this and
  each later update. It also stops the daemon of the previous build. An older
  binary finds no tokens and asks for a login. See [token storage](TOKEN_STORAGE.md).

### Local verification

Use Python 3.11+ for the candidate runner and its regression tests, Bash for
Day-0, and system Git and `/usr/bin/python3` for the fixtures. Use a host
without `/etc/mcpgear/machine.toml`. Each smoke creates its own temporary home.
No tag or publisher credentials are needed.

```bash
cargo test --workspace --locked
cargo test --workspace --locked --features tailnet-gateway
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo clippy --workspace --locked --all-targets --features tailnet-gateway -- -D warnings
cargo build --locked -p mcpgear
bin="$PWD/target/debug/mcpgear"
python3 -I scripts/candidate-smoke.py "$bin"
MCPGEAR_BIN="$bin" ./scripts/day0-smoke.sh
python3 -I tests/candidate_smoke.py "$bin"
cargo build --locked --release -p mcpgear --features tailnet-gateway
bin="$PWD/target/release/mcpgear"
python3 -I scripts/candidate-smoke.py "$bin"
MCPGEAR_BIN="$bin" ./scripts/day0-smoke.sh
```

Pass a trusted binary by explicit path. Day-0 independently tests onboarding
and daemon auto-start. The candidate runner disables auto-start, starts
`daemon start` in the foreground, waits for readiness and reaps it on exit.
It reuses the `repo_scope_e2e` stdio fixture for global and checkout calls,
cross-checkout denials, write-free previews and repeat project sync. It checks
Claude, Codex and Antigravity configs after each operation, including global
rollback while the second checkout remains active. The regression tests inject
bad files, misleading reports and process failures into real candidate runs.
Human approval and [editor recognition](../README.md#switch-builds-and-check-your-editor)
remain manual checks. The workspace suite covers additional providers and partial
write recovery.

The macOS keychain tests create and delete their own temporary keychain file, some
of them in a temporary home. They never open a dialog and never use your login
keychain. The two dialogs of `mcpgear auth unlock` need a manual check.

The remaining sections apply only to an approved publication.

### macOS signature

The keychain identifies `mcpgear` by its code signature. `cargo build` already
gives macOS binaries an ad hoc signature and makes them ignore injected
libraries. Sign the file that you ship or install with the hardened runtime too,
which also keeps debuggers out:

```bash
scripts/sign-macos.sh path/to/mcpgear                      # ad hoc
scripts/sign-macos.sh path/to/mcpgear "Developer ID Application: NAME (TEAMID)"
```

- **Before the next release,** a maintainer must copy
  [`docs/workflows/release.yml`](workflows/release.yml) over
  `.github/workflows/release.yml`. The copy signs the macOS binaries. Without it a
  release still works, but `mcpgear doctor` reports
  `binary protection: library_injection_blocked` instead of `hardened_runtime`.
- With an ad hoc signature each build is a new program to the keychain, so users
  approve once per update. A Developer ID certificate (paid Apple Developer
  Program, private key in the release environment) should remove that step. This has not
  been tested, because no such certificate was available.

## 1. Cut a GitHub Release (`vX.Y.Z`)

1. Ensure `Cargo.toml` workspace version matches `X.Y.Z`, CI is green on `main`, and all release checks pass locally:
   ```bash
   cargo test --workspace --locked
   cargo test --workspace --locked --features tailnet-gateway
   cargo clippy --workspace --all-targets --features tailnet-gateway -- -D warnings
   ./scripts/day0-smoke.sh
   ```
2. Create an annotated tag on `origin/main` and push it (triggers [`.github/workflows/release.yml`](../.github/workflows/release.yml)):
   ```bash
   git tag -a vX.Y.Z -m "mcpgear vX.Y.Z"
   git push origin vX.Y.Z
   ```
3. Wait for the `Release` GitHub Actions workflow to publish:
   - `mcpgear-macos-arm64.tar.gz`
   - `mcpgear-macos-x86_64.tar.gz`
   - `mcpgear-linux-x86_64.tar.gz`
   - `SHA256SUMS.txt`

## 2. Update Homebrew Tap (`PermissionLabs/homebrew-tap`)

After `SHA256SUMS.txt` is published on GitHub Releases:

1. Download `SHA256SUMS.txt` and refresh `docs/homebrew/mcpgear.rb`:
   ```bash
   curl -fsSLO "https://github.com/PermissionLabs/mcpgear/releases/download/vX.Y.Z/SHA256SUMS.txt"
   ./scripts/update-homebrew-formula.sh X.Y.Z SHA256SUMS.txt docs/homebrew/mcpgear.rb
   ```
2. Create (once) and push `Formula/mcpgear.rb` to `https://github.com/PermissionLabs/homebrew-tap`:
   ```bash
   git clone https://github.com/PermissionLabs/homebrew-tap.git
   mkdir -p homebrew-tap/Formula
   cp docs/homebrew/mcpgear.rb homebrew-tap/Formula/mcpgear.rb
   git -C homebrew-tap add Formula/mcpgear.rb
   git -C homebrew-tap commit -m "mcpgear X.Y.Z"
   git -C homebrew-tap push origin main
   ```
3. Users can then install via:
   ```bash
   brew install permissionlabs/tap/mcpgear
   ```

## 3. Publish to crates.io (Topological Order)

`mcpgear` is a 6-crate Cargo workspace (`Cargo.toml`). Internal dependencies use exact workspace `version = "X.Y.Z"` alongside `path = "../..."`, so crates MUST be published in topological dependency order (wait ~15–30 seconds after each tier so the crates.io sparse index updates).

> **Note on local pre-flight packaging:**
> Only leaf crates without internal workspace dependencies (`mcpgear-core`, `mcpgear-transports`) can complete full `cargo package --locked` before any version is published to crates.io. Downstream crates (`mcpgear-auth`, `mcpgear-agent-adapters`, `mcpgear-daemon`, `mcpgear`) resolve their `mcpgear-* = "X.Y.Z"` dependencies against the crates.io index during packaging, so pre-publication local checks use `--list` (and full `cargo publish` / `--dry-run` works once upstream tiers hit the index).

### Pre-flight check

```bash
cargo package --locked -p mcpgear-core
cargo package --locked -p mcpgear-transports
cargo package --locked --list -p mcpgear-auth
cargo package --locked --list -p mcpgear-agent-adapters
cargo package --locked --list -p mcpgear-daemon
cargo package --locked --list -p mcpgear
```

### Publish sequence (`cargo login` required once)

```bash
# Tier 1 — no internal workspace deps (can run in parallel, then wait for index)
cargo publish --locked -p mcpgear-core
cargo publish --locked -p mcpgear-transports
sleep 20

# Tier 2 — depend on mcpgear-core only
cargo publish --locked -p mcpgear-auth
cargo publish --locked -p mcpgear-agent-adapters
sleep 20

# Tier 3 — depends on core + auth + transports
cargo publish --locked -p mcpgear-daemon
sleep 20

# Tier 4 — top-level CLI crate (`mcpgear`)
cargo publish --locked -p mcpgear
```

Users can then install the binary crate directly via:

```bash
# Default build
cargo install mcpgear --locked

# Or with Tailnet Dev Gateway enabled
cargo install mcpgear --locked --features tailnet-gateway
```
