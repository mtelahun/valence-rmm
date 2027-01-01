//! ValenceRMM Agent.

pub mod brew;
pub mod commands;
#[cfg(any(windows, test))]
pub mod desktop_helper;
pub mod notices;
pub mod pairing;
pub mod private_desktop;
#[cfg(windows)]
mod private_desktop_windows;
pub mod remote_desktop;
#[cfg(windows)]
pub mod remote_desktop_windows;
pub mod remote_shell;
pub mod required_applications;
pub mod self_update;
pub mod service;
pub mod services;
pub mod session;
pub mod software;
pub mod software_install;
pub mod state;
mod system_tool;
pub mod telemetry;
pub mod tls;
pub mod update_install;
#[cfg_attr(not(windows), allow(dead_code))]
pub mod update_install_windows;
pub mod updates;
pub mod winget;
