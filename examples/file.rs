//! Keep the original example command available alongside the main binary.
#[path = "../src/cli/mod.rs"]
mod cli;

fn main() -> std::process::ExitCode {
    cli::start()
}
