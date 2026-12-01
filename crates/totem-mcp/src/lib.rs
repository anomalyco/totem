//! `totem-mcp`: Clean-room Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio
//! operating strictly as an authenticated `Agent` principal against `totem-server`.

pub mod client;
pub mod jsonrpc;
pub mod server;

pub use client::{AgentClient, McpClientError};
pub use jsonrpc::{JsonRpcError, JsonRpcRequest, JsonRpcResponse};
pub use server::McpServer;
