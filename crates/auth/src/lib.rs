//! Secret resolution (`exec://`, `env://`, macOS `keychain://`), `zeroize`
//! memory hygiene, compiled-in OAuth quirk profiles, unified OAuth 2.1 PKCE +
//! refresh-token family locking + headless relay, and OS human-presence gating.

pub mod human_presence;
pub mod oauth;
pub mod quirks;
pub mod secret;

pub use human_presence::*;
pub use oauth::*;
pub use quirks::*;
pub use secret::*;
