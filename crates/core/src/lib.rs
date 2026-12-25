//! Pure domain crate for `mcpgear`.
//!
//! Contains configuration schemas, the monotonic credential-class policy engine,
//! mandatory machine-local binding validation, semantic 3-way merge + crash-safe
//! ownership journaling, local catalog cache (`approvals.json`), Mode B output
//! shaping, and `core::redact` (JSON-aware Output Secret Scrubber).
//!
//! By architectural contract, this crate has ZERO dependency on `rmcp`,
//! provider SDKs, or network transports.

pub mod approvals;
pub mod config;
pub mod locks;
pub mod merge;
pub mod policy;
pub mod redact;
pub mod shaping;

pub use config::*;
pub use policy::*;

pub mod workspace;
