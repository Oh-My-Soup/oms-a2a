//! Standalone `oms-a2a` CLI binary entrypoint.

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

use std::{io::Write as _, process::ExitCode};

use clap::Parser as _;
use oms_a2a::cli::{Cli, execute_cli};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut stdout = std::io::stdout().lock();
    match Box::pin(execute_cli(cli, &mut stdout)).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let mut stderr = std::io::stderr().lock();
            let _written: bool = writeln!(stderr, "error: {}", err.public_message()).is_ok();
            ExitCode::FAILURE
        }
    }
}
