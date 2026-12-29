//! Secret resolution (`exec://`, `env://`, macOS `keychain://`), `zeroize`
//! memory hygiene, compiled-in OAuth quirk profiles, unified OAuth 2.1 PKCE +
//! refresh-token family locking + headless relay, and OS human-presence gating.

pub mod human_presence;
#[cfg(target_os = "macos")]
pub mod macos_keychain;
pub mod oauth;
pub mod quirks;
pub mod secret;
pub mod token_store;

pub use human_presence::*;
pub use oauth::*;
pub use quirks::*;
pub use secret::*;
pub use token_store::{MigrationGuard, TokenStoreReport, TokenVault, VaultError, build_id};
