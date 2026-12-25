use std::future::poll_fn;
use std::net::SocketAddr;
use std::task::Poll;
use std::time::Duration;

use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};
#[cfg(not(feature = "chrome-fp"))]
use tokio_rustls::TlsConnector;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Config as YamuxConfig, Connection, Mode};

use crate::config::{ClientConfig, ProxyConfig};
use crate::daemon::Control;
use crate::log::{log_info, log_warn};
use crate::proto::{self, ControlMsg, Hello, ProxyInfo};
use crate::{secure, tls, ws, BoxError};

#[cfg(not(feature = "chrome-fp"))]
type TlsConn = TlsConnector;
#[cfg(feature = "chrome-fp")]
type TlsConn = crate::chrome::ChromeConnector;

type OutReq = oneshot::Sender<Result<yamux::Stream, String>>;

pub async fn run(cfg: ClientConfig, control: Control) -> Result<(), BoxError> {
    #[cfg(not(feature = "chrome-fp"))]
    let connector = TlsConnector::from(tls::client_config(&cfg.client.server_fingerprint)?);
    #[cfg(feature = "chrome-fp")]
    let connector = crate::chrome::ChromeConnector::new(&cfg.client.server_fingerprint)?;
    let token = cfg.client.token.clone().into_bytes();
    let hostname = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "rustunnel-client".to_string());
    let hello = Hello {
        client: hostname,
        version: env!("CARGO_PKG_VERSION").to_string(),
        proxies: cfg.proxy.iter().map(ProxyInfo::from).collect(),
    };
    let mut backoff_ms = 500u64;
    let mut shutdown = Box::pin(crate::daemon::wait_shutdown(&control));
    loop {
        control.set_phase("connecting");
        tokio::select! {
            _ = &mut shutdown => {
                log_info!("shutting down");
                return Ok(());
            }
            res = run_once(&cfg, &connector, &token, &hello, &control) => {
                match res {
                    Ok(()) => {
                        log_info!("session ended");
                        control.set_disconnected(None);
                    }
                    Err(e) => {
                        log_warn!("disconnected: {e}");
                        control.set_disconnected(Some(e.to_string()));
                    }
                }
            }
        }
        log_warn!("reconnecting in {backoff_ms} ms");
        tokio::select! {
            _ = &mut shutdown => {
                log_info!("shutting down");
                return Ok(());
            }
            _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
        }
        backoff_ms = (backoff_ms * 2).min(3000);
    }
}

async fn run_once(
    cfg: &ClientConfig,
    connector: &TlsConn,
    token: &[u8],
    hello: &Hello,
    control: &Control,
) -> Result<(), BoxError> {
    let server = cfg.client.server.as_str();
    let mut addrs = tokio::net::lookup_host(server)
        .await
        .map_err(|e| format!("resolve {server}: {e}"))?;
    let addr: SocketAddr = addrs
        .next()
        .ok_or_else(|| format!("no address found for {server}"))?;
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let server_name = tls::server_name_for(server)?;
    let tls_stream = tokio::time::timeout(
        Duration::from_secs(8),
        connector.connect(server_name, tcp),
    )
    .await
    .map_err(|_| "tls handshake timed out")?
    .map_err(|e| format!("tls handshake: {e}"))?;
    if cfg.client.transport == "raw" {
        return run_secure(tls_stream, token, hello, &cfg.proxy, control).await;
    }
    let ws_stream = tokio::time::timeout(
        Duration::from_secs(8),
        ws::client_handshake(tls_stream, server, &cfg.client.path),
    )
    .await
    .map_err(|_| "ws handshake timed out")?
    .map_err(|e| format!("ws handshake: {e}"))?;
    run_secure(ws_stream, token, hello, &cfg.proxy, control).await
}

async fn run_secure<S>(
    stream: S,
    token: &[u8],
    hello: &Hello,
    proxies: &[ProxyConfig],
    control: &Control,
) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let secure = tokio::time::timeout(
        Duration::from_secs(8),
        secure::client_handshake(stream, token),
    )
    .await
    .map_err(|_| "auth timed out")?
    .map_err(|e| format!("auth: {e}"))?;
    let mut conn = Connection::new(secure.compat(), YamuxConfig::default(), Mode::Client);
    let control_stream = poll_fn(|cx| conn.poll_new_outbound(cx))
        .await
        .map_err(|e| format!("open control stream: {e}"))?;
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<OutReq>();
    let mut driver = tokio::spawn(async move {
        let mut queue: std::collections::VecDeque<OutReq> = std::collections::VecDeque::new();
        poll_fn(|cx| {
            loop {
                while let Poll::Ready(Some(tx)) = out_rx.poll_recv(cx) {
                    queue.push_back(tx);
                }
                if queue.is_empty() {
                    break;
                }
                match conn.poll_new_outbound(cx) {
                    Poll::Ready(Ok(stream)) => {
                        if let Some(tx) = queue.pop_front() {
                            let _ = tx.send(Ok(stream));
                        }
                    }
                    Poll::Ready(Err(e)) => {
                        let msg = e.to_string();
                        if let Some(tx) = queue.pop_front() {
                            let _ = tx.send(Err(msg.clone()));
                        }
                        return Poll::Ready(Err(msg));
                    }
                    Poll::Pending => break,
                }
            }
            loop {
                match conn.poll_next_inbound(cx) {
                    // v1: all streams are opened by the client
                    Poll::Ready(Some(Ok(_stream))) => {}
                    Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e.to_string())),
                    Poll::Ready(None) => return Poll::Ready(Ok(())),
                    Poll::Pending => return Poll::Pending,
                }
            }
        })
        .await
    });
    let result = session_main(control_stream, hello, proxies, out_tx, &mut driver, control).await;
    driver.abort();
    result
}

async fn session_main(
    control_stream: yamux::Stream,
    hello: &Hello,
    proxies: &[ProxyConfig],
    out_tx: mpsc::UnboundedSender<OutReq>,
    driver: &mut tokio::task::JoinHandle<Result<(), String>>,
    control: &Control,
) -> Result<(), BoxError> {
    let (rd, mut wr) = tokio::io::split(control_stream.compat());
    let mut lines = BufReader::new(rd).lines();
    proto::send_control(&mut wr, &ControlMsg::Hello(hello.clone()))
        .await
        .map_err(|e| format!("send hello: {e}"))?;
    let ack_line = tokio::time::timeout(Duration::from_secs(8), lines.next_line())
        .await
        .map_err(|_| "timed out waiting for hello_ack")?
        .map_err(|e| format!("control read: {e}"))?
        .ok_or("server closed the connection (wrong token or fingerprint?)")?;
    match serde_json::from_str::<ControlMsg>(&ack_line).map_err(|e| format!("bad server reply: {e}"))?
    {
        ControlMsg::HelloAck(a) => {
            log_info!(
                "connected: session={} server_version={}",
                a.session,
                a.server_version
            );
            control.set_connected(&a.session);
        }
        ControlMsg::Error { message } => return Err(format!("server error: {message}").into()),
        other => return Err(format!("unexpected server reply: {other:?}").into()),
    }
    let mut next_ping = tokio::time::Instant::now() + rand_secs(10, 20);
    loop {
        tokio::select! {
            _ = &mut *driver => return Err("connection closed".into()),
            _ = tokio::time::sleep_until(next_ping) => {
                proto::send_control(&mut wr, &ControlMsg::Ping { ts: proto::now_ts() })
                    .await
                    .map_err(|e| format!("ping failed: {e}"))?;
                next_ping = tokio::time::Instant::now() + rand_secs(10, 20);
            }
            line = lines.next_line() => {
                let line = line
                    .map_err(|e| format!("control read: {e}"))?
                    .ok_or("control stream closed")?;
                match serde_json::from_str::<ControlMsg>(&line) {
                    Ok(ControlMsg::Pong { .. }) => {}
                    Ok(ControlMsg::OpenTcp { id, proxy }) => {
                        let target = proxies
                            .iter()
                            .find(|p| {
                                p.name == proxy
                                    && matches!(p.kind.as_str(), "tcp" | "http" | "https")
                            })
                            .and_then(|p| p.local.clone());
                        if target.is_none() {
                            log_warn!("server requested unknown proxy {proxy:?}");
                        }
                        let out_tx = out_tx.clone();
                        tokio::spawn(async move { handle_open_tcp(id, target, out_tx).await });
                    }
                    Ok(ControlMsg::OpenUdp { id, proxy }) => {
                        let target = proxies
                            .iter()
                            .find(|p| p.name == proxy && p.kind == "udp")
                            .and_then(|p| p.local.clone());
                        if target.is_none() {
                            log_warn!("server requested unknown udp proxy {proxy:?}");
                        }
                        let out_tx = out_tx.clone();
                        tokio::spawn(async move { handle_open_udp(id, target, out_tx).await });
                    }
                    Ok(ControlMsg::OpenTarget { id, proxy, host, port }) => {
                        let known = proxies
                            .iter()
                            .any(|p| p.name == proxy && p.kind == "socks5");
                        if !known {
                            log_warn!("server requested target via unknown socks5 proxy {proxy:?}");
                        }
                        let out_tx = out_tx.clone();
                        tokio::spawn(async move { handle_open_target(id, host, port, out_tx).await });
                    }
                    Ok(ControlMsg::Error { message }) => return Err(format!("server error: {message}").into()),
                    Ok(other) => log_warn!("unexpected server message: {other:?}"),
                    Err(e) => log_warn!("invalid server message: {e}"),
                }
            }
        }
    }
}

async fn handle_open_tcp(id: u32, local: Option<String>, out_tx: mpsc::UnboundedSender<OutReq>) {
    let (tx, rx) = oneshot::channel::<Result<yamux::Stream, String>>();
    if out_tx.send(tx).is_err() {
        return;
    }
    let stream = match tokio::time::timeout(Duration::from_secs(10), rx).await {
        Ok(Ok(Ok(s))) => s,
        Ok(Ok(Err(e))) => {
            log_warn!("open data stream failed: {e}");
            return;
        }
        _ => {
            log_warn!("timed out opening data stream");
            return;
        }
    };
    let mut remote = stream.compat();
    let mut hdr = [0u8; 5];
    hdr[..4].copy_from_slice(&id.to_be_bytes());
    let tcp = match local {
        Some(local) => match tokio::time::timeout(
            Duration::from_secs(5),
            TcpStream::connect(&local),
        )
        .await
        {
            Ok(Ok(tcp)) => {
                let _ = tcp.set_nodelay(true);
                Some(tcp)
            }
            Ok(Err(e)) => {
                log_warn!("connect local {local} failed: {e}");
                None
            }
            Err(_) => {
                log_warn!("connect local {local} timed out");
                None
            }
        },
        None => None,
    };
    match tcp {
        Some(mut tcp) => {
            hdr[4] = 1;
            if let Err(e) = remote.write_all(&hdr).await {
                log_warn!("write stream header: {e}");
                return;
            }
            let _ = remote.flush().await;
            if let Err(e) = tokio::io::copy_bidirectional(&mut tcp, &mut remote).await {
                log_warn!("forward error: {e}");
            }
        }
        None => {
            hdr[4] = 0;
            let _ = remote.write_all(&hdr).await;
            let _ = remote.flush().await;
        }
    }
}

async fn handle_open_target(
    id: u32,
    host: String,
    port: u16,
    out_tx: mpsc::UnboundedSender<OutReq>,
) {
    let (tx, rx) = oneshot::channel::<Result<yamux::Stream, String>>();
    if out_tx.send(tx).is_err() {
        return;
    }
    let stream = match tokio::time::timeout(Duration::from_secs(10), rx).await {
        Ok(Ok(Ok(s))) => s,
        Ok(Ok(Err(e))) => {
            log_warn!("open data stream failed: {e}");
            return;
        }
        _ => {
            log_warn!("timed out opening data stream");
            return;
        }
    };
    let mut remote = stream.compat();
    let mut hdr = [0u8; 5];
    hdr[..4].copy_from_slice(&id.to_be_bytes());
    let target = match tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(tcp)) => {
            let _ = tcp.set_nodelay(true);
            Some(tcp)
        }
        Ok(Err(e)) => {
            log_warn!("socks5 connect {host}:{port} failed: {e}");
            None
        }
        Err(_) => {
            log_warn!("socks5 connect {host}:{port} timed out");
            None
        }
    };
    match target {
        Some(mut tcp) => {
            hdr[4] = 1;
            if let Err(e) = remote.write_all(&hdr).await {
                log_warn!("write stream header: {e}");
                return;
            }
            let _ = remote.flush().await;
            if let Err(e) = tokio::io::copy_bidirectional(&mut tcp, &mut remote).await {
                log_warn!("forward error: {e}");
            }
        }
        None => {
            hdr[4] = 0;
            let _ = remote.write_all(&hdr).await;
            let _ = remote.flush().await;
        }
    }
}

async fn handle_open_udp(id: u32, local: Option<String>, out_tx: mpsc::UnboundedSender<OutReq>) {
    let (tx, rx) = oneshot::channel::<Result<yamux::Stream, String>>();
    if out_tx.send(tx).is_err() {
        return;
    }
    let stream = match tokio::time::timeout(Duration::from_secs(10), rx).await {
        Ok(Ok(Ok(s))) => s,
        Ok(Ok(Err(e))) => {
            log_warn!("open data stream failed: {e}");
            return;
        }
        _ => {
            log_warn!("timed out opening data stream");
            return;
        }
    };
    let mut remote = stream.compat();
    let mut hdr = [0u8; 5];
    hdr[..4].copy_from_slice(&id.to_be_bytes());
    let udp = match local {
        Some(local) => match connect_udp(&local).await {
            Ok(u) => Some(u),
            Err(e) => {
                log_warn!("udp connect local {local} failed: {e}");
                None
            }
        },
        None => None,
    };
    let Some(udp) = udp else {
        hdr[4] = 0;
        let _ = remote.write_all(&hdr).await;
        let _ = remote.flush().await;
        return;
    };
    hdr[4] = 1;
    if let Err(e) = remote.write_all(&hdr).await {
        log_warn!("write stream header: {e}");
        return;
    }
    let _ = remote.flush().await;
    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            r = proto::read_datagram(&mut remote) => match r {
                Ok(d) => {
                    if let Err(e) = udp.send(&d).await {
                        log_warn!("udp send local failed: {e}");
                        break;
                    }
                }
                Err(_) => break,
            },
            r = udp.recv(&mut buf) => match r {
                Ok(n) => {
                    if let Err(e) = proto::write_datagram(&mut remote, &buf[..n]).await {
                        log_warn!("udp stream write failed: {e}");
                        break;
                    }
                }
                Err(e) => {
                    log_warn!("udp recv local failed: {e}");
                    break;
                }
            },
        }
    }
}

async fn connect_udp(local: &str) -> std::io::Result<UdpSocket> {
    let addr = tokio::net::lookup_host(local)
        .await?
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no address"))?;
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    socket.connect(addr).await?;
    Ok(socket)
}

fn rand_secs(lo: u64, hi: u64) -> Duration {
    let rng = SystemRandom::new();
    let mut b = [0u8; 8];
    let _ = rng.fill(&mut b);
    Duration::from_secs(lo + (u64::from_le_bytes(b) % (hi - lo + 1)))
}
