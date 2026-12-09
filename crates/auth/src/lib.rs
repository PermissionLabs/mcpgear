//! Secret resolution (`exec://`, `env://`, macOS `keychain://`), `zeroize`
//! memory hygiene, and compiled-in OAuth quirk profiles for `mcpgear`.

pub mod quirks;
pub mod secret;

pub use quirks::*;
pub use secret::*;
