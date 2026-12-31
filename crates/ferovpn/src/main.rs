//! The `ferovpn` program: a terminal interface, and the same operations as commands.

mod cli;
mod files;
mod output;
mod polkit;
mod prompt;
mod ssh;
mod tui;

use std::process::ExitCode;

use clap::Parser;
use rustix::process::{Resource, Rlimit, setrlimit};

#[tokio::main]
async fn main() -> ExitCode {
    // Keys can be in memory. Zero would still let Linux pipe a dump to a crash reporter,
    // but it takes a limit of one byte to mean that there must not be a dump at all.
    let _ = setrlimit(Resource::Core, Rlimit { current: Some(1), maximum: Some(1) });

    match cli::run(cli::Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            if !failure.message.is_empty() {
                eprintln!("ferovpn: {}", failure.message);
            }
            ExitCode::from(failure.code)
        }
    }
}
