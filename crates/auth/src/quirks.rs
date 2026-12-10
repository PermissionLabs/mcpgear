//! Compiled-in typed OAuth quirk registry (`registry/oauth-quirks.toml`).
//! Rejects unknown fields and never overrides endpoint URLs or machine.toml trust bindings.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const BUILTIN_OAUTH_QUIRKS_TOML: &str = include_str!("../../../registry/oauth-quirks.toml");

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthQuirkRegistry {
    pub schema_version: u32,
    pub providers: BTreeMap<String, OAuthProviderQuirk>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthProviderQuirk {
    pub registration: RegistrationMode,
    pub supports_pkce_s256: bool,
    pub supports_device_flow: bool,
    pub supports_select_account: bool,
    #[serde(default)]
    pub issuer_hosts: Vec<String>,
    #[serde(default)]
    pub default_scopes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationMode {
    Dcr,
    CimdOrDcr,
    StaticClient,
}

impl OAuthQuirkRegistry {
    pub fn load_builtin() -> Result<Self, toml::de::Error> {
        toml::from_str(BUILTIN_OAUTH_QUIRKS_TOML)
    }

    /// Resolves a provider quirk profile in priority order:
    /// 1) explicit profile name (when non-empty; fails closed without falling back),
    /// 2) exact server ID match in `providers`,
    /// 3) ASCII case-insensitive match against `issuer` host in `issuer_hosts`.
    pub fn resolve(
        &self,
        explicit_profile: Option<&str>,
        server_id: &str,
        issuer: Option<&str>,
    ) -> Option<&OAuthProviderQuirk> {
        if let Some(profile) = explicit_profile.map(str::trim).filter(|s| !s.is_empty()) {
            return self.providers.get(profile);
        }
        if let Some(quirk) = self.providers.get(server_id) {
            return Some(quirk);
        }
        let parsed_host = issuer
            .and_then(|iss| url::Url::parse(iss).ok())
            .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()));
        if let Some(host) = parsed_host {
            return self.providers.values().find(|q| {
                q.issuer_hosts
                    .iter()
                    .any(|ih| ih.eq_ignore_ascii_case(&host))
            });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_compiled_in_oauth_quirks_strictly() {
        let reg = OAuthQuirkRegistry::load_builtin().unwrap();
        assert_eq!(reg.schema_version, 1);
        assert!(reg.providers.contains_key("linear"));
        assert!(reg.providers.contains_key("github"));
        assert!(reg.providers.contains_key("notion"));
        let expo = reg.providers.get("expo").expect("expo quirk missing");
        assert_eq!(expo.registration, RegistrationMode::CimdOrDcr);
        assert!(!expo.supports_select_account);
        assert_eq!(expo.default_scopes, vec!["mcp:access"]);
        assert_eq!(expo.issuer_hosts, vec!["mcp.expo.dev"]);
    }

    #[test]
    fn resolve_precedence_supports_explicit_server_id_and_issuer_host() {
        let reg = OAuthQuirkRegistry::load_builtin().unwrap();

        // Explicit profile overrides server ID and issuer host; unknown explicit profile returns None (no fallback).
        let explicit = reg
            .resolve(Some("github"), "expo", Some("https://mcp.expo.dev"))
            .unwrap();
        assert_eq!(explicit.registration, RegistrationMode::StaticClient);
        assert!(
            reg.resolve(Some("nonexistent"), "expo", Some("https://mcp.expo.dev"))
                .is_none()
        );

        // Exact server ID match when explicit profile is omitted.
        let by_id = reg
            .resolve(None, "expo", Some("https://mcp.linear.app"))
            .unwrap();
        assert!(!by_id.supports_select_account);

        // Issuer host fallback for custom server aliases like `expo-work`.
        let by_host = reg
            .resolve(None, "expo-work", Some("HTTPS://MCP.EXPO.DEV/oauth"))
            .unwrap();
        assert!(!by_host.supports_select_account);
        assert_eq!(by_host.default_scopes, vec!["mcp:access"]);

        // Unmatched custom ID and host -> None
        assert!(
            reg.resolve(None, "custom-srv", Some("https://custom.example.com"))
                .is_none()
        );
    }
}
