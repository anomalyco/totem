//! `totem-mcp`: Clean-room Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio
//! operating strictly as an authenticated `Agent` principal against `totem-server`.

#![forbid(unsafe_code)]

pub mod events;
mod index;
pub mod jsonrpc;
pub mod server;

pub use jsonrpc::{JsonRpcError, JsonRpcNotification, JsonRpcRequest, JsonRpcResponse};
pub use server::McpServer;
pub use totem_client::{ClientError, TotemClient};
