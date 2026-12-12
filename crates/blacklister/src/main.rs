//! blacklister: monitors IP addresses and networks against DNS blocklists (RBLs) and
//! notifies when a listing appears or clears.

#![warn(dead_code_pub_in_binary)]

mod api;
mod cli;
mod config;
mod crypto;
mod dns;
#[cfg(feature = "sqlite")]
mod legacy;
mod notify;
mod wiring;

use std::process::ExitCode;

use clap::Parser as _;
use mimalloc::MiMalloc;

/// mimalloc instead of the musl allocator, which is slow under multi-threaded load.
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

fn main() -> ExitCode {
    // Parsing only; `cli::run` loads the configuration and hands commands that need the
    // store or the engine to `wiring::commands` (`serve` -> `wiring::commands::serve(config)`).
    cli::run(cli::Cli::parse())
}
