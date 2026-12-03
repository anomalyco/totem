//! Pure helpers that put the hub's answers into the home's words.
//!
//! Device lookup and command building are shared with the assistant server, so they live in
//! `totem-client` and are re-exported here.

pub use totem_client::home::{control, find};

pub mod text;
