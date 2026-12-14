//! Pure helpers that put the hub's answers into the home's words.
//!
//! Device lookup and command building are shared with the assistant server, so they live in
//! `wrath-client` and are re-exported here.

pub use wrath_client::home::{control, find};

pub mod text;
