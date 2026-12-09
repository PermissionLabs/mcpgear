# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories on `PermissionLabs/mcpgear` rather than opening a public issue.

## Security Model Summary

- **Machine-Local Trust Root:** Security ceilings (`max_credential_classes`) and mandatory `[bindings.<server>]` live strictly outside Git in `/etc/mcpgear/machine.toml` (required root-owned on `dev-headless` and `ci` hosts) or `~/.local/state/mcpgear/machine.toml` (personal hosts).
- **Allowlist-Only Mode B (v0.1):** Mode B CLI execution (`mcpgear call`) ignores upstream tool annotations in v0.1 and executes only explicitly allowlisted tools.
- **Minimized Secret Exposure:** Secrets are resolved in memory inside `mcpgeard` (`zeroize`) and scrubbed from daemon egress via `core::redact`.
- **Non-Goals:** `mcpgeard` operates as a same-UID local deputy over `0600` Unix Domain Sockets and does not defend against same-UID malware or indirect prompt injection inside dynamic tool response payloads. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full threat model.
