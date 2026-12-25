#[cfg(feature = "chrome-fp")]
mod chrome;
mod client;
mod config;
mod daemon;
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

use daemon::Role;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let result: Result<ExitCode, BoxError> = match arg_refs.as_slice() {
        ["--version"] | ["-V"] => {
            println!("rustunnel {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        ["server", path] => run_foreground(Role::Server, path),
        ["client", path] => run_foreground(Role::Client, path),
        ["server", cmd, path] => run_daemon_cmd(Role::Server, cmd, path),
        ["client", cmd, path] => run_daemon_cmd(Role::Client, cmd, path),
        ["__daemon-run", role, path] => match Role::parse(role) {
            Some(role) => daemon::run_child(role, path).map(|()| ExitCode::SUCCESS),
            None => Err(format!("invalid role {role:?}").into()),
        },
        _ => {
            eprintln!(
                "usage:\n  rustunnel server <server.toml>\n  rustunnel client <client.toml>\n  rustunnel <server|client> start|status|stop|restart <config.toml>\n  rustunnel --version"
            );
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_foreground(role: Role, path: &str) -> Result<ExitCode, BoxError> {
    match role {
        Role::Server => {
            let cfg = config::ServerConfig::load(path)?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(server::run(cfg, daemon::Control::new()))?;
        }
        Role::Client => {
            let cfg = config::ClientConfig::load(path)?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(client::run(cfg, daemon::Control::new()))?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_daemon_cmd(role: Role, cmd: &str, path: &str) -> Result<ExitCode, BoxError> {
    match cmd {
        "start" => daemon::start(role, path),
        "status" => daemon::status(role, path),
        "stop" => daemon::stop(role, path),
        "restart" => daemon::restart(role, path),
        _ => Err(format!("unknown command {cmd:?} (expected start|status|stop|restart)").into()),
    }
}
