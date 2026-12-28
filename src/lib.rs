pub mod audit;
pub mod auth;
pub mod config;
pub mod ipc;
pub mod model;
pub mod service;
pub mod session;

use std::path::Path;

pub const APP_NAME: &str = "Husk";
pub const PROTOCOL_VERSION: u32 = 1;

pub fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn wide_opt(path: &Path) -> Option<Vec<u16>> {
    path.to_str().map(wide)
}

/// Entry wiring target for the `husk` binary. The UI replaces this in the next task.
pub fn run() -> Result<(), String> {
    Err(format!("{APP_NAME}: no launcher command is available yet"))
}
