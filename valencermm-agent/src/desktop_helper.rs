//! The helper of a Console Takeover, a hidden subcommand of the Agent. It runs as the person at
//! the screen, with their normal rights: it shows them the banner, sends their screen and does what
//! the Operator's keys and pointer say. The service (`remote_desktop`) starts and ends it.

pub mod input;
mod keysyms;
pub mod rfb;
#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use self::windows::run;
