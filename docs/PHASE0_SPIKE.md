# Phase 0 Feasibility Spike Findings

> **Date:** 2026-12-10  
> **Host:** macOS arm64 (Apple Silicon) · `rustc 1.100.0` / `cargo 1.100.0`

## Verified Live Provider Surfaces

| Provider | Tested Version | Config File(s) | Skill Discovery Root | Key Findings |
|---|---|---|---|---|
| **Claude Code** | `2.1.337` | `~/.claude.json` (`mcpServers`, `projects[<path>].mcpServers`), `<repo>/.mcp.json` | `~/.claude/skills/<name>/SKILL.md` (1 level deep) | `claude mcp add-json` is available; `~/.claude/skills/synced/` exists in real setups, confirming copy-with-provenance + foreign-host detection in `mcpgear doctor` is essential. |
| **Codex CLI** | `0.172.0` | `$CODEX_HOME/config.toml` (default `~/.codex/config.toml`), `.codex/config.toml` | `~/.agents/skills/<name>/SKILL.md` (legacy `~/.codex/skills` has `.system/`) | `codex mcp add/remove/list` available; `toml_edit` CST preserves user comments and unrelated tables cleanly. |
| **Antigravity** | Built-in docs + T3 provider instance | Global: `~/.gemini/config/mcp_config.json`; Workspace: `.agents/mcp_config.json`; Plugin: `plugins/<name>/mcp_config.json`; T3-managed: `~/.t3/userdata/providers/antigravity/<hash>/config/mcp_config.json` | Global: `~/.gemini/config/skills/<name>/SKILL.md`; Workspace: `.agents/skills/<name>/SKILL.md` | Official customization docs confirm `url` is canonical (`serverUrl` accepted as legacy alias), legacy SSE is unsupported, and native `plugins/<name>/plugin.json` bundles `mcp_config.json` + `skills/` + `rules/AGENTS.md` cleanly. T3-managed instance paths stay strictly opt-in via `machine.toml` `extra_config_paths`. |

## Protocol & Workspace Decisions Confirmed

1. **Pure-Rust MCP 2025-11-25 JSON-RPC transport crate (`mcpgear-transports`)**: Keeps `core` 100% free of protocol/SDK types, compiles fast with minimal dependencies, and gives exact control over per-connection session isolation, circuit-breaker `initialize` negotiation, and lazy stdio reaping without fighting high-level SDK assumptions.
2. **Golden Fixtures**: Redacted structural fixtures for Claude Code (`claude_user_config.json`), Codex CLI (`codex_config.toml`), and Antigravity (`antigravity_mcp_config.json`) live under `tests/fixtures/` and gate every adapter test.
