//! Interactive and command-line entry point for KripPGC.
mod cli;

fn main() -> std::process::ExitCode {
    cli::start()
}
