use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMsg {
    Hello(Hello),
    HelloAck(HelloAck),
    Ping { ts: u64 },
    Pong { ts: u64 },
    OpenTcp { id: u32, proxy: String },
    OpenUdp { id: u32, proxy: String },
    OpenTarget {
        id: u32,
        proxy: String,
        host: String,
        port: u16,
    },
    Error { message: String },
    Goodbye,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    pub client: String,
    pub version: String,
    #[serde(default)]
    pub proxies: Vec<ProxyInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloAck {
    pub session: String,
    pub server_version: String,
}

impl From<&crate::config::ProxyConfig> for ProxyInfo {
    fn from(p: &crate::config::ProxyConfig) -> Self {
        Self {
            name: p.name.clone(),
            kind: p.kind.clone(),
            local: p.local.clone(),
            remote_port: p.remote_port,
            domain: p.domain.clone(),
        }
    }
}

pub fn now_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub async fn send_control<W: AsyncWrite + Unpin>(
    wr: &mut W,
    msg: &ControlMsg,
) -> std::io::Result<()> {
    let mut buf = serde_json::to_vec(msg).map_err(std::io::Error::other)?;
    buf.push(b'\n');
    wr.write_all(&buf).await?;
    wr.flush().await
}

pub async fn write_datagram<W: AsyncWrite + Unpin>(wr: &mut W, data: &[u8]) -> std::io::Result<()> {
    if data.len() > 0xFFFF {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "datagram too large",
        ));
    }
    wr.write_all(&(data.len() as u16).to_be_bytes()).await?;
    wr.write_all(data).await?;
    wr.flush().await
}

pub async fn read_datagram<R: AsyncRead + Unpin>(rd: &mut R) -> std::io::Result<Vec<u8>> {
    let mut hdr = [0u8; 2];
    rd.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes(hdr) as usize;
    let mut buf = vec![0u8; len];
    if len > 0 {
        rd.read_exact(&mut buf).await?;
    }
    Ok(buf)
}
