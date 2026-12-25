use std::collections::{HashMap, HashSet};
use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::TlsAcceptor;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Config as YamuxConfig, Connection, Mode};

use crate::config::ServerConfig;
use crate::daemon::Control;
use crate::log::{log_info, log_warn};
use crate::proto::{self, ControlMsg, HelloAck};
use crate::{secure, socks5, tls, web, ws, BoxError};

type PendingMap = Arc<Mutex<HashMap<u32, oneshot::Sender<yamux::Stream>>>>;

#[derive(Clone)]
struct TunCfg {
    transport: String,
    path: String,
}

struct TaskGroup(Vec<tokio::task::JoinHandle<()>>);

impl Drop for TaskGroup {
    fn drop(&mut self) {
        for t in &self.0 {
            t.abort();
        }
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

const PROTO_TCP: u8 = 1;
const PROTO_UDP: u8 = 2;

#[derive(Default)]
struct PortRegistry {
    ports: Mutex<HashSet<(u8, u16)>>,
}

struct PortGuard {
    reg: Arc<PortRegistry>,
    key: (u8, u16),
}

impl Drop for PortGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.reg.ports.lock() {
            set.remove(&self.key);
        }
    }
}

impl PortRegistry {
    fn reserve(self: &Arc<Self>, proto: u8, port: u16) -> Result<PortGuard, ()> {
        let key = (proto, port);
        let mut set = self.ports.lock().map_err(|_| ())?;
        if set.insert(key) {
            Ok(PortGuard {
                reg: self.clone(),
                key,
            })
        } else {
            Err(())
        }
    }
}

pub async fn run(cfg: ServerConfig, control: Control) -> Result<(), BoxError> {
    let data_dir = std::path::Path::new(&cfg.server.data_dir);
    let bind_ip = cfg
        .server
        .bind
        .parse::<SocketAddr>()
        .ok()
        .map(|sa| sa.ip())
        .filter(|ip| !ip.is_unspecified());
    let (cert, key, fp) = tls::load_or_generate_cert(data_dir, bind_ip)?;
    log_info!("server certificate sha256: {fp}");
    let acceptor = TlsAcceptor::from(tls::server_config(cert, key)?);
    let token = Arc::new(cfg.server.token.clone().into_bytes());
    let ports = Arc::new(PortRegistry::default());
    let tun = TunCfg {
        transport: cfg.server.transport.clone(),
        path: cfg.server.path.clone(),
    };
    let decoy: Arc<String> = match &cfg.server.decoy_file {
        Some(path) => Arc::new(
            std::fs::read_to_string(path).map_err(|e| format!("read decoy_file {path}: {e}"))?,
        ),
        None => Arc::new(ws::default_decoy().to_string()),
    };
    let listener = TcpListener::bind(&cfg.server.bind)
        .await
        .map_err(|e| format!("bind {}: {e}", cfg.server.bind))?;
    control.set_listening(&cfg.server.bind);
    log_info!(
        "listening on {} (tls 1.3, transport {})",
        cfg.server.bind,
        tun.transport
    );
    let mut shutdown = Box::pin(crate::daemon::wait_shutdown(&control));
    loop {
        tokio::select! {
            res = listener.accept() => {
                let (tcp, peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        log_warn!("accept failed: {e}");
                        continue;
                    }
                };
                let _ = tcp.set_nodelay(true);
                let acceptor = acceptor.clone();
                let token = token.clone();
                let ports = ports.clone();
                let tun = tun.clone();
                let decoy = decoy.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_conn(tcp, peer, acceptor, token, tun, ports, decoy).await
                    {
                        log_warn!("connection {peer}: {e}");
                    }
                });
            }
            _ = &mut shutdown => {
                log_info!("shutting down");
                break;
            }
        }
    }
    Ok(())
}

async fn handle_conn(
    mut tcp: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    token: Arc<Vec<u8>>,
    tun: TunCfg,
    ports: Arc<PortRegistry>,
    decoy: Arc<String>,
) -> Result<(), BoxError> {
    // Plain HTTP probes on the TLS port get a normal-looking decoy page.
    {
        let mut peek = [0u8; 8];
        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(5), tcp.peek(&mut peek)).await {
            if n >= 4 && ws::is_http_prefix(&peek[..n]) {
                let _ = ws::write_decoy(&mut tcp, &decoy).await;
                return Ok(());
            }
        }
    }
    let tls_stream = match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(format!("tls handshake: {e}").into()),
        Err(_) => return Err("tls handshake timeout".into()),
    };
    if tun.transport == "raw" {
        return handle_secure(tls_stream, peer, token, ports, decoy).await;
    }
    let ws_stream = match ws::server_handshake(tls_stream, &tun.path, &decoy).await {
        Ok(Some(s)) => s,
        // not a valid websocket upgrade: decoy page was already sent
        Ok(None) => return Ok(()),
        Err(e) => return Err(format!("ws handshake: {e}").into()),
    };
    handle_secure(ws_stream, peer, token, ports, decoy).await
}

async fn handle_secure<S>(
    stream: S,
    peer: SocketAddr,
    token: Arc<Vec<u8>>,
    ports: Arc<PortRegistry>,
    decoy: Arc<String>,
) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let secure = match tokio::time::timeout(
        Duration::from_secs(10),
        secure::server_handshake(stream, &token),
    )
    .await
    {
        Ok(Ok(Some(s))) => s,
        // wrong token: close silently, nothing distinguishable from a dead connection
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(e)) => return Err(format!("auth: {e}").into()),
        Err(_) => return Err("auth timeout".into()),
    };
    run_session(secure, peer, ports, decoy).await
}

async fn run_session<S>(
    secure: S,
    peer: SocketAddr,
    ports: Arc<PortRegistry>,
    decoy: Arc<String>,
) -> Result<(), BoxError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut conn = Connection::new(secure.compat(), YamuxConfig::default(), Mode::Server);
    let (tx, mut rx) = mpsc::unbounded_channel::<yamux::Stream>();
    let mut driver = tokio::spawn(async move {
        poll_fn(|cx| loop {
            match conn.poll_next_inbound(cx) {
                Poll::Ready(Some(Ok(stream))) => {
                    let _ = tx.send(stream);
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e.to_string())),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        })
        .await
    });
    let result: Result<(), BoxError> = match rx.recv().await {
        Some(control) => {
            tokio::select! {
                r = handle_control(control, rx, peer, ports, decoy) => r,
                r = &mut driver => match r {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(e)) => Err(format!("yamux: {e}").into()),
                    Err(e) => Err(format!("driver task: {e}").into()),
                },
            }
        }
        None => Ok(()),
    };
    driver.abort();
    result
}

async fn handle_control(
    control: yamux::Stream,
    mut inbound: mpsc::UnboundedReceiver<yamux::Stream>,
    peer: SocketAddr,
    ports: Arc<PortRegistry>,
    decoy: Arc<String>,
) -> Result<(), BoxError> {
    let (rd, wr) = tokio::io::split(control.compat());
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ControlMsg>();
    let _writer = AbortOnDrop(tokio::spawn(async move {
        let mut wr = wr;
        while let Some(msg) = ctrl_rx.recv().await {
            if proto::send_control(&mut wr, &msg).await.is_err() {
                break;
            }
        }
    }));
    let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
    let mut lines = BufReader::new(rd).lines();
    let mut greeted = false;
    let mut tasks = TaskGroup(Vec::new());
    let result: Result<(), BoxError> = loop {
        tokio::select! {
            line = lines.next_line() => {
                let line = match line {
                    Ok(Some(l)) => l,
                    Ok(None) => break Ok(()),
                    Err(e) => break Err(format!("control read: {e}").into()),
                };
                let msg: ControlMsg = match serde_json::from_str(&line) {
                    Ok(m) => m,
                    Err(e) => {
                        log_warn!("{peer}: invalid control message: {e}");
                        break Ok(());
                    }
                };
                match msg {
                    ControlMsg::Hello(h) => {
                        if greeted {
                            log_warn!("{peer}: duplicate hello");
                            continue;
                        }
                        greeted = true;
                        let session = secure::random_hex(8);
                        log_info!(
                            "{peer} session {session}: client={} version={} proxies={}",
                            h.client,
                            h.version,
                            h.proxies.len()
                        );
                        let _ = ctrl_tx.send(ControlMsg::HelloAck(HelloAck {
                            session,
                            server_version: env!("CARGO_PKG_VERSION").to_string(),
                        }));
                        for p in &h.proxies {
                            let Some(port) = p.remote_port else { continue };
                            let started = match p.kind.as_str() {
                                "tcp" => {
                                    start_tcp_proxy(
                                        p.name.clone(),
                                        port,
                                        ctrl_tx.clone(),
                                        pending.clone(),
                                        ports.clone(),
                                    )
                                    .await
                                }
                                "udp" => {
                                    start_udp_proxy(
                                        p.name.clone(),
                                        port,
                                        ctrl_tx.clone(),
                                        pending.clone(),
                                        ports.clone(),
                                    )
                                    .await
                                }
                                "socks5" => {
                                    start_socks5_proxy(
                                        p.name.clone(),
                                        port,
                                        ctrl_tx.clone(),
                                        pending.clone(),
                                        ports.clone(),
                                    )
                                    .await
                                }
                                _ => continue,
                            };
                            match started {
                                Ok(t) => tasks.0.push(t),
                                Err(e) => log_warn!("{peer}: proxy {}: {e}", p.name),
                            }
                        }
                        let mut web_ports: HashMap<
                            u16,
                            (HashMap<String, String>, HashMap<String, String>),
                        > = HashMap::new();
                        for p in &h.proxies {
                            if p.kind != "http" && p.kind != "https" {
                                continue;
                            }
                            let (Some(port), Some(domain)) = (p.remote_port, p.domain.as_deref())
                            else {
                                continue;
                            };
                            let domain = web::normalize_domain(domain);
                            if domain.is_empty() {
                                continue;
                            }
                            let entry = web_ports.entry(port).or_default();
                            if p.kind == "http" {
                                entry.0.insert(domain, p.name.clone());
                            } else {
                                entry.1.insert(domain, p.name.clone());
                            }
                        }
                        for (port, (http_routes, https_routes)) in web_ports {
                            match start_web_proxy(
                                port,
                                http_routes,
                                https_routes,
                                ctrl_tx.clone(),
                                pending.clone(),
                                ports.clone(),
                                decoy.clone(),
                            )
                            .await
                            {
                                Ok(t) => tasks.0.push(t),
                                Err(e) => log_warn!("{peer}: web port {port}: {e}"),
                            }
                        }
                    }
                    ControlMsg::Ping { ts } => {
                        let _ = ctrl_tx.send(ControlMsg::Pong { ts });
                    }
                    ControlMsg::Goodbye => break Ok(()),
                    other => log_warn!("{peer}: unexpected message: {other:?}"),
                }
            }
            stream = inbound.recv() => {
                match stream {
                    Some(stream) => dispatch_inbound(stream, &pending, peer).await,
                    None => break Ok(()),
                }
            }
        }
    };
    drop(tasks);
    if greeted {
        log_info!("{peer}: control channel closed");
    }
    result
}

async fn dispatch_inbound(stream: yamux::Stream, pending: &PendingMap, peer: SocketAddr) {
    let mut compat = stream.compat();
    let mut hdr = [0u8; 5];
    if let Err(e) = compat.read_exact(&mut hdr).await {
        log_warn!("{peer}: data stream header: {e}");
        return;
    }
    let id = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let status = hdr[4];
    let stream = compat.into_inner();
    let tx = pending.lock().ok().and_then(|mut m| m.remove(&id));
    if status == 1 {
        if let Some(tx) = tx {
            let _ = tx.send(stream);
        }
    }
}

async fn start_tcp_proxy(
    name: String,
    port: u16,
    ctrl_tx: mpsc::UnboundedSender<ControlMsg>,
    pending: PendingMap,
    ports: Arc<PortRegistry>,
) -> Result<tokio::task::JoinHandle<()>, BoxError> {
    let guard = ports
        .reserve(PROTO_TCP, port)
        .map_err(|_| format!("remote_port {port} is already bound by another session"))?;
    let bind_addr = format!("0.0.0.0:{port}");
    let listener = TcpListener::bind(&bind_addr)
        .await
        .map_err(|e| format!("bind {bind_addr}: {e}"))?;
    log_info!("proxy {name}: tcp listening on {bind_addr}");
    Ok(tokio::spawn(async move {
        let _guard = guard;
        loop {
            let (tcp, src) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    log_warn!("proxy {name}: accept failed: {e}");
                    continue;
                }
            };
            let _ = tcp.set_nodelay(true);
            let ctrl_tx = ctrl_tx.clone();
            let pending = pending.clone();
            let name = name.clone();
            tokio::spawn(async move {
                if let Err(e) = forward_tcp(tcp, &name, ctrl_tx, pending).await {
                    log_warn!("proxy {name}: {src}: {e}");
                }
            });
        }
    }))
}

async fn open_named_stream(
    name: &str,
    ctrl_tx: mpsc::UnboundedSender<ControlMsg>,
    pending: PendingMap,
) -> Result<yamux::Stream, BoxError> {
    let (tx, rx) = oneshot::channel::<yamux::Stream>();
    let id = loop {
        let id = secure::random_u32();
        let mut map = pending.lock().map_err(|_| "pending map poisoned")?;
        if let std::collections::hash_map::Entry::Vacant(e) = map.entry(id) {
            e.insert(tx);
            break id;
        }
    };
    if ctrl_tx
        .send(ControlMsg::OpenTcp {
            id,
            proxy: name.to_string(),
        })
        .is_err()
    {
        pending.lock().unwrap().remove(&id);
        return Err("session closed".into());
    }
    match tokio::time::timeout(Duration::from_secs(10), rx).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(_)) => {
            pending.lock().unwrap().remove(&id);
            Err("client failed to open stream".into())
        }
        Err(_) => {
            pending.lock().unwrap().remove(&id);
            Err("timed out waiting for client stream".into())
        }
    }
}

async fn forward_tcp(
    mut tcp: TcpStream,
    name: &str,
    ctrl_tx: mpsc::UnboundedSender<ControlMsg>,
    pending: PendingMap,
) -> Result<(), BoxError> {
    let stream = open_named_stream(name, ctrl_tx, pending).await?;
    let mut remote = stream.compat();
    tokio::io::copy_bidirectional(&mut tcp, &mut remote).await?;
    Ok(())
}

async fn start_socks5_proxy(
    name: String,
    port: u16,
    ctrl_tx: mpsc::UnboundedSender<ControlMsg>,
    pending: PendingMap,
    ports: Arc<PortRegistry>,
) -> Result<tokio::task::JoinHandle<()>, BoxError> {
    let guard = ports
        .reserve(PROTO_TCP, port)
        .map_err(|_| format!("remote_port {port} is already bound by another session"))?;
    let bind_addr = format!("0.0.0.0:{port}");
    let listener = TcpListener::bind(&bind_addr)
        .await
        .map_err(|e| format!("bind {bind_addr}: {e}"))?;
    log_info!("proxy {name}: socks5 listening on {bind_addr}");
    Ok(tokio::spawn(async move {
        let _guard = guard;
        let mut conn_tasks = TaskGroup(Vec::new());
        loop {
            let (tcp, src) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    log_warn!("socks5 {port}: accept failed: {e}");
                    continue;
                }
            };
            let _ = tcp.set_nodelay(true);
            conn_tasks.0.retain(|h| !h.is_finished());
            let ctrl_tx = ctrl_tx.clone();
            let pending = pending.clone();
            let name = name.clone();
            conn_tasks.0.push(tokio::spawn(async move {
                if let Err(e) = handle_socks5_conn(tcp, src, &name, ctrl_tx, pending).await {
                    log_warn!("socks5 {name}: {src}: {e}");
                }
            }));
        }
    }))
}

async fn handle_socks5_conn(
    mut tcp: TcpStream,
    _src: SocketAddr,
    name: &str,
    ctrl_tx: mpsc::UnboundedSender<ControlMsg>,
    pending: PendingMap,
) -> Result<(), BoxError> {
    let req = tokio::time::timeout(
        Duration::from_secs(15),
        socks5::server_handshake(&mut tcp),
    )
    .await
    .map_err(|_| "socks5 handshake timeout")??;
    let socks5::Request::Connect { host, port } = req;
    let (tx, rx) = oneshot::channel::<yamux::Stream>();
    let id = loop {
        let id = secure::random_u32();
        let mut map = pending.lock().map_err(|_| "pending map poisoned")?;
        if let std::collections::hash_map::Entry::Vacant(e) = map.entry(id) {
            e.insert(tx);
            break id;
        }
    };
    if ctrl_tx
        .send(ControlMsg::OpenTarget {
            id,
            proxy: name.to_string(),
            host: host.clone(),
            port,
        })
        .is_err()
    {
        pending.lock().unwrap().remove(&id);
        return Err("session closed".into());
    }
    let stream = match tokio::time::timeout(Duration::from_secs(15), rx).await {
        Ok(Ok(s)) => s,
        Ok(Err(_)) => {
            pending.lock().unwrap().remove(&id);
            let _ = socks5::send_reply(&mut tcp, 0x05).await;
            return Ok(());
        }
        Err(_) => {
            pending.lock().unwrap().remove(&id);
            let _ = socks5::send_reply(&mut tcp, 0x04).await;
            return Ok(());
        }
    };
    socks5::send_reply(&mut tcp, 0x00).await?;
    let mut remote = stream.compat();
    tokio::io::copy_bidirectional(&mut tcp, &mut remote).await?;
    Ok(())
}

async fn start_web_proxy(
    port: u16,
    http_routes: HashMap<String, String>,
    https_routes: HashMap<String, String>,
    ctrl_tx: mpsc::UnboundedSender<ControlMsg>,
    pending: PendingMap,
    ports: Arc<PortRegistry>,
    decoy: Arc<String>,
) -> Result<tokio::task::JoinHandle<()>, BoxError> {
    let guard = ports
        .reserve(PROTO_TCP, port)
        .map_err(|_| format!("remote_port {port} is already bound by another session"))?;
    let bind_addr = format!("0.0.0.0:{port}");
    let listener = TcpListener::bind(&bind_addr)
        .await
        .map_err(|e| format!("bind {bind_addr}: {e}"))?;
    log_info!(
        "web listening on {bind_addr} (http routes {}, https routes {})",
        http_routes.len(),
        https_routes.len()
    );
    Ok(tokio::spawn(async move {
        let _guard = guard;
        let mut conn_tasks = TaskGroup(Vec::new());
        loop {
            let (tcp, src) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    log_warn!("web {port}: accept failed: {e}");
                    continue;
                }
            };
            let _ = tcp.set_nodelay(true);
            conn_tasks.0.retain(|h| !h.is_finished());
            let http_routes = http_routes.clone();
            let https_routes = https_routes.clone();
            let ctrl_tx = ctrl_tx.clone();
            let pending = pending.clone();
            let decoy = decoy.clone();
            conn_tasks.0.push(tokio::spawn(async move {
                if let Err(e) =
                    handle_web_conn(tcp, src, http_routes, https_routes, ctrl_tx, pending, decoy)
                        .await
                {
                    log_warn!("web {port}: {src}: {e}");
                }
            }));
        }
    }))
}

async fn handle_web_conn(
    mut tcp: TcpStream,
    _src: SocketAddr,
    http_routes: HashMap<String, String>,
    https_routes: HashMap<String, String>,
    ctrl_tx: mpsc::UnboundedSender<ControlMsg>,
    pending: PendingMap,
    decoy: Arc<String>,
) -> Result<(), BoxError> {
    enum Mode {
        Http(Option<String>),
        Tls(Option<String>),
    }
    let mut buf = vec![0u8; 16384];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mode = loop {
        let n = match tokio::time::timeout_at(deadline, tcp.peek(&mut buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(format!("peek: {e}").into()),
            Err(_) => return Ok(()),
        };
        if n == 0 {
            return Ok(());
        }
        if web::is_tls_prefix(&buf[..n]) {
            match web::parse_sni(&buf[..n]) {
                web::Parse::Complete(sni) => break Mode::Tls(sni),
                web::Parse::Incomplete if n < buf.len() => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                web::Parse::Incomplete | web::Parse::Invalid => return Ok(()),
            }
        } else if ws::is_http_prefix(&buf[..n]) {
            match web::parse_host(&buf[..n]) {
                web::Parse::Complete(host) => break Mode::Http(host),
                web::Parse::Incomplete if n < buf.len() => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                web::Parse::Incomplete | web::Parse::Invalid => {
                    let _ = ws::write_not_found(&mut tcp).await;
                    return Ok(());
                }
            }
        } else {
            let _ = ws::write_decoy(&mut tcp, &decoy).await;
            return Ok(());
        }
    };
    match mode {
        Mode::Http(host) => {
            let target = host.as_deref().and_then(|h| http_routes.get(h));
            match target {
                Some(name) => {
                    let stream = open_named_stream(name, ctrl_tx, pending).await?;
                    let mut remote = stream.compat();
                    tokio::io::copy_bidirectional(&mut tcp, &mut remote).await?;
                }
                None => {
                    let _ = ws::write_not_found(&mut tcp).await;
                }
            }
        }
        Mode::Tls(sni) => {
            let target = sni.as_deref().and_then(|s| https_routes.get(s));
            if let Some(name) = target {
                let stream = open_named_stream(name, ctrl_tx, pending).await?;
                let mut remote = stream.compat();
                tokio::io::copy_bidirectional(&mut tcp, &mut remote).await?;
            }
        }
    }
    Ok(())
}

async fn start_udp_proxy(
    name: String,
    port: u16,
    ctrl_tx: mpsc::UnboundedSender<ControlMsg>,
    pending: PendingMap,
    ports: Arc<PortRegistry>,
) -> Result<tokio::task::JoinHandle<()>, BoxError> {
    let guard = ports
        .reserve(PROTO_UDP, port)
        .map_err(|_| format!("remote_port {port} is already bound by another session"))?;
    let bind_addr = format!("0.0.0.0:{port}");
    let socket = UdpSocket::bind(&bind_addr)
        .await
        .map_err(|e| format!("bind udp {bind_addr}: {e}"))?;
    let socket = Arc::new(socket);
    log_info!("proxy {name}: udp listening on {bind_addr}");
    Ok(tokio::spawn(async move {
        let _guard = guard;
        let assoc_map: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let mut assoc_tasks = TaskGroup(Vec::new());
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, src) = match socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    log_warn!("proxy {name}: udp recv failed: {e}");
                    continue;
                }
            };
            let payload = buf[..n].to_vec();
            let mut map = assoc_map.lock().unwrap();
            if let Some(tx) = map.get(&src) {
                match tx.try_send(payload.clone()) {
                    Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        map.remove(&src);
                    }
                }
            }
            let (tx, rx) = mpsc::channel::<Vec<u8>>(256);
            let _ = tx.try_send(payload);
            map.insert(src, tx);
            assoc_tasks.0.retain(|h| !h.is_finished());
            let socket = socket.clone();
            let ctrl_tx = ctrl_tx.clone();
            let pending = pending.clone();
            let assoc_map = assoc_map.clone();
            let name = name.clone();
            assoc_tasks.0.push(tokio::spawn(async move {
                udp_assoc(socket, src, rx, &name, ctrl_tx, pending, assoc_map).await;
            }));
        }
    }))
}

async fn udp_assoc(
    socket: Arc<UdpSocket>,
    src: SocketAddr,
    mut rx: mpsc::Receiver<Vec<u8>>,
    name: &str,
    ctrl_tx: mpsc::UnboundedSender<ControlMsg>,
    pending: PendingMap,
    assoc_map: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>>,
) {
    let res: Result<(), BoxError> = async {
        let (tx, orx) = oneshot::channel::<yamux::Stream>();
        let id = loop {
            let id = secure::random_u32();
            let mut map = pending.lock().map_err(|_| "pending map poisoned")?;
            if let std::collections::hash_map::Entry::Vacant(e) = map.entry(id) {
                e.insert(tx);
                break id;
            }
        };
        if ctrl_tx
            .send(ControlMsg::OpenUdp {
                id,
                proxy: name.to_string(),
            })
            .is_err()
        {
            pending.lock().unwrap().remove(&id);
            return Err("session closed".into());
        }
        let stream = match tokio::time::timeout(Duration::from_secs(10), orx).await {
            Ok(Ok(s)) => s,
            Ok(Err(_)) => {
                pending.lock().unwrap().remove(&id);
                return Err("client failed to open stream".into());
            }
            Err(_) => {
                pending.lock().unwrap().remove(&id);
                return Err("timed out waiting for client stream".into());
            }
        };
        let mut remote = stream.compat();
        let idle = Duration::from_secs(60);
        let mut deadline = tokio::time::Instant::now() + idle;
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => break,
                d = rx.recv() => match d {
                    Some(d) => {
                        proto::write_datagram(&mut remote, &d).await?;
                        deadline = tokio::time::Instant::now() + idle;
                    }
                    None => break,
                },
                r = proto::read_datagram(&mut remote) => match r {
                    Ok(d) => {
                        socket.send_to(&d, src).await?;
                        deadline = tokio::time::Instant::now() + idle;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(e.into()),
                },
            }
        }
        Ok(())
    }
    .await;
    if let Err(e) = res {
        log_warn!("proxy {name}: udp {src}: {e}");
    }
    if let Ok(mut map) = assoc_map.lock() {
        map.remove(&src);
    }
}
