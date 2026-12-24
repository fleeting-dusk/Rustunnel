#[cfg(feature = "chrome-fp")]
mod chrome;
mod client;
mod config;
mod log;
mod proto;
mod secure;
mod server;
mod socks5;
mod tls;
mod web;
mod ws;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let result: Result<(), BoxError> = match arg_refs.as_slice() {
        ["--version"] | ["-V"] => {
            println!("rustunnel {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ["server", path] => run_server(path),
        ["client", path] => run_client(path),
        _ => {
            eprintln!(
                "usage:\n  rustunnel server <server.toml>\n  rustunnel client <client.toml>\n  rustunnel --version"
            );
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_server(path: &str) -> Result<(), BoxError> {
    let cfg = config::ServerConfig::load(path)?;
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(server::run(cfg))
}

fn run_client(path: &str) -> Result<(), BoxError> {
    let cfg = config::ClientConfig::load(path)?;
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(client::run(cfg))
}
