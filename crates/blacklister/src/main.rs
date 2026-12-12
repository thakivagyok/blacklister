//! blacklister: monitors IP addresses and networks against DNS blocklists (RBLs) and
//! notifies when a listing appears or clears.

#![warn(dead_code_pub_in_binary)]

mod api;
mod cli;
mod config;
mod crypto;
mod dns;
mod notify;
mod wiring;

use std::process::ExitCode;

use clap::Parser as _;
use mimalloc::MiMalloc;

/// The release version, as in `v2026.12.0` without the `v`: set at compile time through
/// `BLACKLISTER_BUILD_VERSION` by the release image build. Local builds report the crate
/// version with `-dev`. Reported by `--version`, in the `User-Agent` of outbound requests and
/// in the `OpenAPI` document.
pub(crate) const VERSION: &str = match option_env!("BLACKLISTER_BUILD_VERSION") {
    Some(version) => version,
    None => concat!(env!("CARGO_PKG_VERSION"), "-dev"),
};

/// mimalloc instead of the musl allocator, which is slow under multi-threaded load.
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

fn main() -> ExitCode {
    // Parsing only; `cli::run` loads the configuration and hands commands that need the
    // store or the engine to `wiring::commands` (`serve` -> `wiring::commands::serve(config)`).
    cli::run(cli::Cli::parse())
}
