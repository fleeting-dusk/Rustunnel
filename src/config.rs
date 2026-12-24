use serde::Deserialize;

use crate::BoxError;

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub server: ServerSection,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerSection {
    pub bind: String,
    pub token: String,
    #[serde(default = "default_data_dir")]
    pub data_dir: String,
    #[serde(default = "default_transport")]
    pub transport: String,
    #[serde(default = "default_ws_path")]
    pub path: String,
    #[serde(default)]
    pub decoy_file: Option<String>,
}

fn default_data_dir() -> String {
    "./data".to_string()
}

fn default_transport() -> String {
    "ws".to_string()
}

fn default_ws_path() -> String {
    "/ws".to_string()
}

fn validate_transport(transport: &str, path: &str) -> Result<(), BoxError> {
    if !matches!(transport, "ws" | "raw") {
        return Err(format!("unsupported transport {transport:?} (expected \"ws\" or \"raw\")").into());
    }
    if !path.starts_with('/') {
        return Err(format!("path must start with '/', got {path:?}").into());
    }
    Ok(())
}

impl ServerConfig {
    pub fn load(path: &str) -> Result<Self, BoxError> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
        let cfg: ServerConfig = toml::from_str(&text).map_err(|e| format!("parse {path}: {e}"))?;
        if cfg.server.token.len() < 8 {
            return Err("server.token is too short (minimum 8 chars)".into());
        }
        if cfg.server.bind.parse::<std::net::SocketAddr>().is_err() {
            return Err(format!("server.bind must be ip:port, got {:?}", cfg.server.bind).into());
        }
        validate_transport(&cfg.server.transport, &cfg.server.path)?;
        Ok(cfg)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ClientConfig {
    pub client: ClientSection,
    #[serde(default)]
    pub proxy: Vec<ProxyConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ClientSection {
    pub server: String,
    pub token: String,
    pub server_fingerprint: String,
    #[serde(default = "default_transport")]
    pub transport: String,
    #[serde(default = "default_ws_path")]
    pub path: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProxyConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub local: Option<String>,
    #[serde(default)]
    pub remote_port: Option<u16>,
    #[serde(default)]
    pub domain: Option<String>,
}

const PROXY_KINDS: &[&str] = &["tcp", "udp", "http", "https", "socks5"];

impl ClientConfig {
    pub fn load(path: &str) -> Result<Self, BoxError> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
        let cfg: ClientConfig = toml::from_str(&text).map_err(|e| format!("parse {path}: {e}"))?;
        if cfg.client.token.len() < 8 {
            return Err("client.token is too short (minimum 8 chars)".into());
        }
        if cfg.client.server.is_empty() {
            return Err("client.server is required".into());
        }
        validate_transport(&cfg.client.transport, &cfg.client.path)?;
        let mut seen = std::collections::HashSet::new();
        for p in &cfg.proxy {
            if p.name.is_empty() || !seen.insert(p.name.as_str()) {
                return Err(format!("proxy name missing or duplicated: {:?}", p.name).into());
            }
            if !PROXY_KINDS.contains(&p.kind.as_str()) {
                return Err(format!("proxy {}: unsupported type {:?}", p.name, p.kind).into());
            }
            if matches!(p.kind.as_str(), "tcp" | "udp")
                && (p.local.is_none() || p.remote_port.is_none())
            {
                return Err(format!("proxy {}: {} requires local and remote_port", p.name, p.kind).into());
            }
            if p.kind == "socks5" && p.remote_port.is_none() {
                return Err(format!("proxy {}: socks5 requires remote_port", p.name).into());
            }
            if matches!(p.kind.as_str(), "http" | "https")
                && (p.local.is_none() || p.domain.is_none() || p.remote_port.is_none())
            {
                return Err(format!(
                    "proxy {}: {} requires local, domain and remote_port",
                    p.name, p.kind
                )
                .into());
            }
        }
        Ok(cfg)
    }
}
