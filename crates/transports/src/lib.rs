//! Isolated MCP upstream transport implementations (`stdio`, `streamable-http`,
//! and outbound Option B `gateway`) targeting pinned MCP protocol revision `2025-11-25`.

mod body;
pub mod gateway;
pub mod http;
pub mod protocol;
pub mod stdio;

pub use gateway::*;
pub use http::*;
pub use protocol::*;
pub use stdio::*;
