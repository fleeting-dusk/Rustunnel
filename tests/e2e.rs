use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_rustunnel");
const TOKEN: &str = "e2e-token-0123456789abcdef";

fn free_tcp_port(seen: &mut HashSet<u16>) -> u16 {
    loop {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        if seen.insert(port) {
            return port;
        }
    }
}

fn free_udp_port(seen: &mut HashSet<u16>) -> u16 {
    loop {
        let port = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        if seen.insert(port) {
            return port;
        }
    }
}

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Tunnel {
    _server: KillOnDrop,
    _client: KillOnDrop,
    _dir: TempDir,
}

fn spawn(bin: &str, args: &[&str], log_path: &Path) -> Child {
    let out = File::create(log_path).unwrap();
    let err = out.try_clone().unwrap();
    Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .unwrap()
}

fn wait_tcp(port: u16, timeout: Duration) {
    let addr = format!("127.0.0.1:{port}").parse().unwrap();
    let deadline = Instant::now() + timeout;
    loop {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            return;
        }
        assert!(Instant::now() < deadline, "port {port} did not open in time");
        thread::sleep(Duration::from_millis(30));
    }
}

impl Tunnel {
    fn start(name: &str, sport: u16, transport: &str, proxies: &str, markers: &[&str]) -> Tunnel {
        let dir = TempDir(
            std::env::temp_dir().join(format!("rustunnel-e2e-{}-{name}", std::process::id())),
        );
        let _ = fs::remove_dir_all(&dir.0);
        fs::create_dir_all(&dir.0).unwrap();
        let dir_s = dir.0.to_string_lossy().replace('\\', "/");
        let server_toml = dir.0.join("server.toml");
        fs::write(
            &server_toml,
            format!(
                "[server]\nbind = \"127.0.0.1:{sport}\"\ntoken = \"{TOKEN}\"\n\
                 data_dir = \"{dir_s}\"\ntransport = \"{transport}\"\npath = \"/ws\"\n"
            ),
        )
        .unwrap();
        let server_log = dir.0.join("server.log");
        let server = KillOnDrop(spawn(
            BIN,
            &["server", server_toml.to_str().unwrap()],
            &server_log,
        ));

        let cert_path = dir.0.join("cert.der");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !cert_path.exists() {
            assert!(Instant::now() < deadline, "server did not create cert.der");
            thread::sleep(Duration::from_millis(20));
        }
        wait_tcp(sport, Duration::from_secs(10));

        let cert = fs::read(&cert_path).unwrap();
        let digest = ring::digest::digest(&ring::digest::SHA256, &cert);
        let fp: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        let client_toml = dir.0.join("client.toml");
        fs::write(
            &client_toml,
            format!(
                "[client]\nserver = \"127.0.0.1:{sport}\"\ntoken = \"{TOKEN}\"\n\
                 server_fingerprint = \"{fp}\"\ntransport = \"{transport}\"\npath = \"/ws\"\n\n{proxies}"
            ),
        )
        .unwrap();
        let client_log = dir.0.join("client.log");
        let client = KillOnDrop(spawn(
            BIN,
            &["client", client_toml.to_str().unwrap()],
            &client_log,
        ));

        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let slog = fs::read_to_string(&server_log).unwrap_or_default();
            let clog = fs::read_to_string(&client_log).unwrap_or_default();
            if clog.contains("connected:") && markers.iter().all(|m| slog.contains(m)) {
                break;
            }
            if Instant::now() > deadline {
                panic!(
                    "tunnel not ready\n--- server.log ---\n{slog}\n--- client.log ---\n{clog}"
                );
            }
            thread::sleep(Duration::from_millis(50));
        }
        Tunnel {
            _server: server,
            _client: client,
            _dir: dir,
        }
    }
}

fn connect(port: u16) -> TcpStream {
    let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    s
}

fn spawn_tcp_echo(port: u16) {
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut c) = conn else { continue };
            thread::spawn(move || {
                let mut buf = [0u8; 65536];
                loop {
                    match c.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if c.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
}

fn spawn_udp_echo(port: u16) {
    let sock = UdpSocket::bind(("127.0.0.1", port)).unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 65535];
        while let Ok((n, src)) = sock.recv_from(&mut buf) {
            let _ = sock.send_to(&buf[..n], src);
        }
    });
}

fn spawn_http_backend(port: u16, tag: &'static str) {
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut c) = conn else { continue };
            thread::spawn(move || {
                let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let body = format!("BACKEND_{tag}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = c.write_all(resp.as_bytes());
                let _ = c.flush();
            });
        }
    });
}

mod tlsutil {
    use std::sync::Arc;

    use rustls::client::danger::{
        HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    };
    use rustls::crypto::WebPkiSupportedAlgorithms;
    use rustls::pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
    };
    use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};

    #[derive(Debug)]
    struct NoVerify {
        algs: WebPkiSupportedAlgorithms,
    }

    impl ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.algs.supported_schemes()
        }
    }

    #[allow(deprecated)]
    pub fn server_config(name: &str) -> Arc<ServerConfig> {
        let ck = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
        let cert = ck.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        )
    }

    #[allow(deprecated)]
    pub fn client_config() -> Arc<ClientConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let algs = provider.signature_verification_algorithms.clone();
        Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerify { algs }))
                .with_no_client_auth(),
        )
    }
}

fn spawn_tls_backend(port: u16, name: &str, tag: &'static str) {
    let cfg = tlsutil::server_config(name);
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(tcp) = conn else { continue };
            let cfg = cfg.clone();
            thread::spawn(move || {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                    return;
                };
                let mut tls = rustls::StreamOwned::new(conn, tcp);
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    match tls.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            req.extend_from_slice(&buf[..n]);
                            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let body = format!("TLS_BACKEND_{tag}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.flush();
            });
        }
    });
}

fn tls_http_get(port: u16, sni: &str) -> String {
    let cfg = tlsutil::client_config();
    let name = rustls::pki_types::ServerName::try_from(sni.to_string()).unwrap();
    let conn = rustls::ClientConnection::new(cfg, name).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, connect(port));
    let req = format!("GET / HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes()).unwrap();
    tls.flush().unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tls.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn http_get(port: u16, host: &str) -> String {
    let mut s = connect(port);
    let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn socks5_connect(port: u16, host: &str, dport: u16) -> TcpStream {
    let mut s = connect(port);
    s.write_all(&[5, 1, 0]).unwrap();
    let mut r = [0u8; 2];
    s.read_exact(&mut r).unwrap();
    assert_eq!(r, [5, 0], "socks5 greeting reply");
    let hb = host.as_bytes();
    let mut req = vec![5, 1, 0, 3, hb.len() as u8];
    req.extend_from_slice(hb);
    req.extend_from_slice(&dport.to_be_bytes());
    s.write_all(&req).unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).unwrap();
    assert_eq!(&rep[..2], &[5, 0], "socks5 connect reply");
    s
}

#[test]
fn full_stack_over_ws() {
    let mut seen = HashSet::new();
    let sport = free_tcp_port(&mut seen);
    let tcp_remote = free_tcp_port(&mut seen);
    let udp_remote = free_udp_port(&mut seen);
    let socks_remote = free_tcp_port(&mut seen);
    let web_remote = free_tcp_port(&mut seen);
    let echo_tcp = free_tcp_port(&mut seen);
    let echo_udp = free_udp_port(&mut seen);
    let http_a = free_tcp_port(&mut seen);
    let http_b = free_tcp_port(&mut seen);
    let tls_a = free_tcp_port(&mut seen);
    let tls_b = free_tcp_port(&mut seen);

    spawn_tcp_echo(echo_tcp);
    spawn_udp_echo(echo_udp);
    spawn_http_backend(http_a, "A");
    spawn_http_backend(http_b, "B");
    spawn_tls_backend(tls_a, "sec-a.test", "A");
    spawn_tls_backend(tls_b, "sec-b.test", "B");

    let proxies = format!(
        r#"[[proxy]]
name = "tcp"
type = "tcp"
local = "127.0.0.1:{echo_tcp}"
remote_port = {tcp_remote}

[[proxy]]
name = "udp"
type = "udp"
local = "127.0.0.1:{echo_udp}"
remote_port = {udp_remote}

[[proxy]]
name = "socks"
type = "socks5"
remote_port = {socks_remote}

[[proxy]]
name = "http-a"
type = "http"
domain = "a.test"
local = "127.0.0.1:{http_a}"
remote_port = {web_remote}

[[proxy]]
name = "http-b"
type = "http"
domain = "b.test"
local = "127.0.0.1:{http_b}"
remote_port = {web_remote}

[[proxy]]
name = "tls-a"
type = "https"
domain = "sec-a.test"
local = "127.0.0.1:{tls_a}"
remote_port = {web_remote}

[[proxy]]
name = "tls-b"
type = "https"
domain = "sec-b.test"
local = "127.0.0.1:{tls_b}"
remote_port = {web_remote}
"#
    );
    let _tunnel = Tunnel::start(
        "full-ws",
        sport,
        "ws",
        &proxies,
        &[
            "proxy tcp: tcp listening",
            "proxy udp: udp listening",
            "proxy socks: socks5 listening",
            "web listening on",
        ],
    );

    // TCP forward
    let mut s = connect(tcp_remote);
    s.write_all(b"hello tcp e2e").unwrap();
    let mut got = [0u8; 13];
    s.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"hello tcp e2e");

    // UDP forward
    let u = UdpSocket::bind("127.0.0.1:0").unwrap();
    u.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    u.send_to(b"ping udp e2e", ("127.0.0.1", udp_remote)).unwrap();
    let mut ubuf = [0u8; 1024];
    let (n, _) = u.recv_from(&mut ubuf).unwrap();
    assert_eq!(&ubuf[..n], b"ping udp e2e");

    // SOCKS5 reverse proxy: domain name is resolved/connected on the client side
    let mut s = socks5_connect(socks_remote, "127.0.0.1", echo_tcp);
    let payload: Vec<u8> = (0..32_768).map(|i| (i * 31 % 251) as u8).collect();
    s.write_all(&payload).unwrap();
    let mut echoed = vec![0u8; payload.len()];
    s.read_exact(&mut echoed).unwrap();
    assert_eq!(echoed, payload);

    // HTTP Host routing on the shared web port
    let a = http_get(web_remote, "a.test");
    assert!(a.contains("BACKEND_A"), "http a.test -> {a:?}");
    let b = http_get(web_remote, "b.test");
    assert!(b.contains("BACKEND_B"), "http b.test -> {b:?}");
    let missing = http_get(web_remote, "unknown.test");
    assert!(missing.contains("404 Not Found"), "http unknown -> {missing:?}");

    // HTTPS SNI routing (TLS passthrough) on the same port
    let a = tls_http_get(web_remote, "sec-a.test");
    assert!(a.contains("TLS_BACKEND_A"), "sni sec-a.test -> {a:?}");
    let b = tls_http_get(web_remote, "sec-b.test");
    assert!(b.contains("TLS_BACKEND_B"), "sni sec-b.test -> {b:?}");

    // Active-probe fallback: non-HTTP, non-TLS traffic gets the decoy page
    let mut s = connect(web_remote);
    s.write_all(b"probe bytes\r\n\r\n").unwrap();
    let mut decoy = Vec::new();
    let _ = s.read_to_end(&mut decoy);
    let decoy = String::from_utf8_lossy(&decoy);
    assert!(decoy.starts_with("HTTP/1.1 200 OK"), "decoy -> {decoy:?}");
    assert!(decoy.contains("Welcome to nginx!"), "decoy -> {decoy:?}");
}

#[test]
fn tcp_roundtrip_over_raw() {
    let mut seen = HashSet::new();
    let sport = free_tcp_port(&mut seen);
    let tcp_remote = free_tcp_port(&mut seen);
    let echo_tcp = free_tcp_port(&mut seen);
    spawn_tcp_echo(echo_tcp);

    let proxies = format!(
        "[[proxy]]\nname = \"tcp\"\ntype = \"tcp\"\nlocal = \"127.0.0.1:{echo_tcp}\"\nremote_port = {tcp_remote}\n"
    );
    let _tunnel = Tunnel::start(
        "raw-tcp",
        sport,
        "raw",
        &proxies,
        &["proxy tcp: tcp listening"],
    );

    let mut s = connect(tcp_remote);
    let payload: Vec<u8> = (0..32_768).map(|i| (i * 17 % 253) as u8).collect();
    s.write_all(&payload).unwrap();
    let mut echoed = vec![0u8; payload.len()];
    s.read_exact(&mut echoed).unwrap();
    assert_eq!(echoed, payload);
}

fn run_cli(args: &[&str]) -> std::process::Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if cond() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn kill_pid(pid: u32) {
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/F", "/PID", &pid.to_string()])
            .output();
    }
    #[cfg(unix)]
    {
        let _ = Command::new("kill").args(["-9", &pid.to_string()]).output();
    }
}

struct StopDaemonOnDrop {
    role: &'static str,
    config: PathBuf,
}

impl Drop for StopDaemonOnDrop {
    fn drop(&mut self) {
        if let Some(path) = self.config.to_str() {
            let _ = Command::new(BIN).args([self.role, "stop", path]).output();
        }
    }
}

#[test]
fn daemon_client_lifecycle() {
    let mut seen = HashSet::new();
    let sport = free_tcp_port(&mut seen);
    let tcp_remote = free_tcp_port(&mut seen);
    let echo_tcp = free_tcp_port(&mut seen);
    spawn_tcp_echo(echo_tcp);

    let dir = TempDir(
        std::env::temp_dir().join(format!("rustunnel-daemon-e2e-{}", std::process::id())),
    );
    let _ = fs::remove_dir_all(&dir.0);
    fs::create_dir_all(&dir.0).unwrap();
    let dir_s = dir.0.to_string_lossy().replace('\\', "/");
    let server_toml = dir.0.join("server.toml");
    fs::write(
        &server_toml,
        format!(
            "[server]\nbind = \"127.0.0.1:{sport}\"\ntoken = \"{TOKEN}\"\n\
             data_dir = \"{dir_s}\"\ntransport = \"ws\"\npath = \"/ws\"\n"
        ),
    )
    .unwrap();
    let _server_guard = StopDaemonOnDrop {
        role: "server",
        config: server_toml.clone(),
    };
    let out = run_cli(&["server", "start", server_toml.to_str().unwrap()]);
    assert!(out.status.success(), "server start failed: {out:?}");
    let cert_path = dir.0.join("cert.der");
    assert!(
        wait_until(Duration::from_secs(10), || cert_path.exists()),
        "server did not create cert.der"
    );
    wait_tcp(sport, Duration::from_secs(10));
    let cert = fs::read(&cert_path).unwrap();
    let digest = ring::digest::digest(&ring::digest::SHA256, &cert);
    let fp: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let client_toml = dir.0.join("client.toml");
    fs::write(
        &client_toml,
        format!(
            "[client]\nserver = \"127.0.0.1:{sport}\"\ntoken = \"{TOKEN}\"\n\
             server_fingerprint = \"{fp}\"\ntransport = \"ws\"\npath = \"/ws\"\n\n\
             [[proxy]]\nname = \"tcp\"\ntype = \"tcp\"\nlocal = \"127.0.0.1:{echo_tcp}\"\nremote_port = {tcp_remote}\n"
        ),
    )
    .unwrap();
    let cpath = client_toml.to_str().unwrap();
    let state_path = PathBuf::from(format!("{cpath}.state"));
    let log_path = PathBuf::from(format!("{cpath}.log"));
    let _guard = StopDaemonOnDrop {
        role: "client",
        config: client_toml.clone(),
    };

    let out = run_cli(&["client", "status", cpath]);
    assert_eq!(out.status.code(), Some(3), "status before start: {out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("not running"));

    let out = run_cli(&["client", "start", cpath]);
    assert!(out.status.success(), "start failed: {out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("started rustunnel client"),
        "start stdout: {:?}",
        String::from_utf8_lossy(&out.stdout)
    );

    assert!(
        wait_until(Duration::from_secs(15), || {
            fs::read_to_string(&log_path)
                .unwrap_or_default()
                .contains("connected:")
        }),
        "daemon client did not connect; log: {:?}",
        fs::read_to_string(&log_path)
    );
    assert!(
        !fs::read_to_string(&log_path).unwrap_or_default().contains(TOKEN),
        "token leaked into client daemon log"
    );

    let out = run_cli(&["client", "status", cpath]);
    assert!(out.status.success(), "status failed: {out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("running"), "status stdout: {stdout}");
    assert!(stdout.contains("phase: connected"), "status stdout: {stdout}");
    assert!(stdout.contains("session:"), "status stdout: {stdout}");

    let out = run_cli(&["client", "start", cpath]);
    assert!(!out.status.success(), "duplicate start should fail: {out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("already running"),
        "duplicate stderr: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut s = connect(tcp_remote);
    s.write_all(b"daemon e2e").unwrap();
    let mut got = [0u8; 10];
    s.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"daemon e2e");

    let out = run_cli(&["client", "stop", cpath]);
    assert!(out.status.success(), "stop failed: {out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("stopped"),
        "stop stdout: {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(!state_path.exists(), "state should be removed after stop");
    assert!(
        wait_until(Duration::from_secs(5), || {
            TcpListener::bind(("127.0.0.1", tcp_remote)).is_ok()
        }),
        "remote port did not get released after stop"
    );

    let out = run_cli(&["client", "status", cpath]);
    assert_eq!(out.status.code(), Some(3), "status after stop: {out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("not running"));
    let out = run_cli(&["client", "stop", cpath]);
    assert!(out.status.success(), "idempotent stop failed: {out:?}");

    let out = run_cli(&["client", "start", cpath]);
    assert!(out.status.success(), "second start failed: {out:?}");
    assert!(
        wait_until(Duration::from_secs(5), || state_path.exists()),
        "state file missing after start"
    );
    let state: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    let pid = state["pid"].as_u64().unwrap() as u32;
    kill_pid(pid);
    let mut saw_stale = false;
    assert!(
        wait_until(Duration::from_secs(5), || {
            let out = run_cli(&["client", "status", cpath]);
            let stdout = String::from_utf8_lossy(&out.stdout);
            if out.status.code() == Some(3) && stdout.contains("stale") {
                saw_stale = true;
                return true;
            }
            false
        }),
        "status did not report stale after kill (saw_stale={saw_stale})"
    );
    assert!(!state_path.exists(), "stale state should be removed");
}

#[test]
fn daemon_server_lifecycle() {
    let mut seen = HashSet::new();
    let sport = free_tcp_port(&mut seen);
    let dir = TempDir(
        std::env::temp_dir().join(format!("rustunnel-daemon-server-e2e-{}", std::process::id())),
    );
    let _ = fs::remove_dir_all(&dir.0);
    fs::create_dir_all(&dir.0).unwrap();
    let dir_s = dir.0.to_string_lossy().replace('\\', "/");
    let server_toml = dir.0.join("server.toml");
    fs::write(
        &server_toml,
        format!(
            "[server]\nbind = \"127.0.0.1:{sport}\"\ntoken = \"{TOKEN}\"\n\
             data_dir = \"{dir_s}\"\ntransport = \"ws\"\npath = \"/ws\"\n"
        ),
    )
    .unwrap();
    let spath = server_toml.to_str().unwrap();
    let _guard = StopDaemonOnDrop {
        role: "server",
        config: server_toml.clone(),
    };

    let out = run_cli(&["server", "start", spath]);
    assert!(out.status.success(), "server start failed: {out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("started rustunnel server"),
        "server start stdout: {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
    wait_tcp(sport, Duration::from_secs(10));

    let out = run_cli(&["server", "status", spath]);
    assert!(out.status.success(), "server status failed: {out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("running"), "server status: {stdout}");
    assert!(stdout.contains("phase: listening"), "server status: {stdout}");
    assert!(stdout.contains("listen: 127.0.0.1:"), "server status: {stdout}");

    let state_path = PathBuf::from(format!("{spath}.state"));
    let state: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    assert_eq!(state["role"], "server");
    let ctrl_port = state["port"].as_u64().unwrap() as u16;
    let mut ctrl = TcpStream::connect(("127.0.0.1", ctrl_port)).unwrap();
    ctrl.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    ctrl.write_all(b"{\"token\":\"wrong\",\"cmd\":\"stop\"}\n").unwrap();
    let mut buf = [0u8; 512];
    let n = ctrl.read(&mut buf).unwrap();
    let reply = String::from_utf8_lossy(&buf[..n]);
    assert!(reply.contains("unauthorized"), "bad token reply: {reply}");
    let out = run_cli(&["server", "status", spath]);
    assert!(out.status.success(), "status after bad control request: {out:?}");

    let out = run_cli(&["server", "start", spath]);
    assert!(!out.status.success(), "duplicate server start should fail: {out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("already running"),
        "duplicate server stderr: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run_cli(&["server", "restart", spath]);
    assert!(out.status.success(), "server restart failed: {out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("started rustunnel server"),
        "server restart stdout: {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
    wait_tcp(sport, Duration::from_secs(10));
    let out = run_cli(&["server", "status", spath]);
    assert!(out.status.success(), "status after restart: {out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("running"));

    let dup_toml = dir.0.join("server-dup.toml");
    fs::write(
        &dup_toml,
        format!(
            "[server]\nbind = \"127.0.0.1:{sport}\"\ntoken = \"{TOKEN}\"\n\
             data_dir = \"{dir_s}\"\ntransport = \"ws\"\npath = \"/ws\"\n"
        ),
    )
    .unwrap();
    let dup_path = dup_toml.to_str().unwrap();
    let out = run_cli(&["server", "start", dup_path]);
    assert!(!out.status.success(), "duplicate bind start should fail: {out:?}");
    assert!(
        !PathBuf::from(format!("{dup_path}.state")).exists(),
        "failed start left a state file"
    );

    let out = run_cli(&["server", "stop", spath]);
    assert!(out.status.success(), "server stop failed: {out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("stopped"),
        "server stop stdout: {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
    let log_path = PathBuf::from(format!("{spath}.log"));
    assert!(
        !fs::read_to_string(&log_path).unwrap_or_default().contains(TOKEN),
        "token leaked into server daemon log"
    );
    let addr: std::net::SocketAddr = format!("127.0.0.1:{sport}").parse().unwrap();
    assert!(
        wait_until(Duration::from_secs(5), || {
            TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_err()
        }),
        "server port still accepting connections after stop"
    );
    assert!(
        TcpListener::bind(("127.0.0.1", sport)).is_ok(),
        "server port not released after stop"
    );
}
