//! The home's vocabulary shared by every client: finding a device by the name people use,
//! and the request each everyday command sends. Pure: no I/O, unit tested here, used by the
//! `totem` command and the `totem-mcp` assistant server alike.

pub mod control;
pub mod find;
