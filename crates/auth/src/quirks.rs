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

    /// Resolves a provider quirk profile strictly without trusting local server IDs over an issuer:
    /// 1) explicit profile name (fails closed with an error if unknown),
    /// 2) when `issuer` is given, ASCII case-insensitive host match against `issuer_hosts` only
    ///    (never falls back to `server_id` when `issuer` belongs to another server),
    /// 3) when `issuer` is absent, exact `server_id` lookup in `providers`.
    pub fn resolve(
        &self,
        explicit_profile: Option<&str>,
        server_id: &str,
        issuer: Option<&str>,
    ) -> Result<Option<&OAuthProviderQuirk>, String> {
        if let Some(raw_profile) = explicit_profile {
            return match self.providers.get(raw_profile) {
                Some(quirk) => Ok(Some(quirk)),
                None => {
                    let known: Vec<&str> = self.providers.keys().map(String::as_str).collect();
                    Err(format!(
                        "unknown OAuth quirk profile '{raw_profile}'; known profiles: {}",
                        known.join(", ")
                    ))
                }
            };
        }
        if let Some(iss) = issuer {
            let parsed_host = url::Url::parse(iss)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()));
            if let Some(host) = parsed_host {
                return Ok(self.providers.values().find(|q| {
                    q.issuer_hosts
                        .iter()
                        .any(|ih| ih.eq_ignore_ascii_case(&host))
                }));
            }
            return Ok(None);
        }
        Ok(self.providers.get(server_id))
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
    fn resolve_enforces_issuer_authority_and_rejects_unknown_explicit_profile() {
        let reg = OAuthQuirkRegistry::load_builtin().unwrap();

        // Explicit profile overrides server ID and issuer host; unknown explicit profile fails closed with Err.
        let explicit = reg
            .resolve(Some("github"), "expo", Some("https://mcp.expo.dev"))
            .unwrap()
            .unwrap();
        assert_eq!(explicit.registration, RegistrationMode::StaticClient);
        assert!(
            reg.resolve(Some("nonexistent"), "expo", Some("https://mcp.expo.dev"))
                .is_err()
        );
        assert!(
            reg.resolve(Some(" expo "), "expo", Some("https://mcp.expo.dev"))
                .is_err()
        );

        // When issuer is given, issuer_hosts wins over local server_id (prevents reserved-ID hijacking).
        let by_issuer_linear = reg
            .resolve(None, "expo", Some("https://mcp.linear.app"))
            .unwrap()
            .unwrap();
        assert_eq!(by_issuer_linear.registration, RegistrationMode::Dcr);
        assert!(by_issuer_linear.supports_select_account);

        let custom_issuer_on_reserved_id = reg
            .resolve(None, "github", Some("https://custom.example.com"))
            .unwrap();
        assert!(custom_issuer_on_reserved_id.is_none());

        // Issuer host match for custom server aliases like `expo-work`.
        let by_host = reg
            .resolve(None, "expo-work", Some("HTTPS://MCP.EXPO.DEV/oauth"))
            .unwrap()
            .unwrap();
        assert!(!by_host.supports_select_account);
        assert_eq!(by_host.default_scopes, vec!["mcp:access"]);

        // Server ID fallback ONLY when issuer is None.
        let by_id_no_issuer = reg.resolve(None, "expo", None).unwrap().unwrap();
        assert!(!by_id_no_issuer.supports_select_account);

        // Unmatched custom ID with no issuer -> Ok(None)
        assert!(reg.resolve(None, "custom-srv", None).unwrap().is_none());
    }
}
