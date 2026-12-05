//! Where the hub is and how to sign in: the lookup lives in `totem-daemon`, shared with
//! `totem-mcp`, so both find the same hub the same way.

pub use totem_daemon::connect::*;
