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
    }
}
