//! Where the hub is and how to sign in: the lookup lives in `wrath-daemon`, shared with
//! `wrath-mcp`, so both find the same hub the same way.

pub use wrath_daemon::connect::*;
