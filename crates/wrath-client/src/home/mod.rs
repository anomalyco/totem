//! The home's vocabulary shared by every client: finding a device by the name people use,
//! and the request each everyday command sends. Pure: no I/O, unit tested here, used by the
//! `wrath` command and the `wrath-mcp` assistant server alike.

pub mod control;
pub mod find;
