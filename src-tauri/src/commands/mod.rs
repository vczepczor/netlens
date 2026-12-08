//! Tauri commands. Each command is a thin adapter: take input, call
//! `netscope-core`, return the result. No business logic here.

pub mod app;
pub mod capture;
pub mod diag;
pub mod discovery;
pub mod history;
pub mod portscan;
pub mod report;
pub mod schedules;
pub mod security;
pub mod update;
pub mod upnp;
pub mod wifi;
