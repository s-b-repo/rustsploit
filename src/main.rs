//! rustsploit binary entry point — the framework lives in the library
//! crate (`src/lib.rs`); see `rustsploit::run`.

use colored::*;

#[tokio::main]
async fn main() {
    if let Err(e) = rustsploit::run().await {
        eprintln!("{} {}", "❌".red(), e);
        std::process::exit(1);
    }
}
