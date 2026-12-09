//! Isolated MCP upstream transport implementations (`stdio` and `streamable-http`)
//! targeting pinned MCP protocol revision `2025-11-25`.

pub mod http;
pub mod protocol;
pub mod stdio;

pub use http::*;
pub use protocol::*;
pub use stdio::*;
