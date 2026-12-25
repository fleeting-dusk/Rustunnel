use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::config::{ClientConfig, ServerConfig};
use crate::log::{log_info, log_warn};
use crate::proto;
use crate::{client, server, BoxError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Client => "client",
            Role::Server => "server",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "client" => Some(Role::Client),
            "server" => Some(Role::Server),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Snapshot {
    pub phase: String,
    pub session: Option<String>,
    pub last_error: Option<String>,
    pub reconnects: u64,
    pub listen: Option<String>,
}

#[derive(Clone)]
pub struct Control {
    inner: Arc<ControlInner>,
}

struct ControlInner {
    snapshot: Mutex<Snapshot>,
    stop_tx: watch::Sender<bool>,
    started_at: u64,
}

impl Control {
    pub fn new() -> Self {
        let (stop_tx, _) = watch::channel(false);
        Self {
            inner: Arc::new(ControlInner {
                snapshot: Mutex::new(Snapshot {
                    phase: "starting".into(),
                    ..Default::default()
                }),
                stop_tx,
                started_at: proto::now_ts(),
            }),
        }
    }

    pub fn stop(&self) {
        self.inner.stop_tx.send_replace(true);
    }

    fn subscribe(&self) -> watch::Receiver<bool> {
        self.inner.stop_tx.subscribe()
    }

    pub fn snapshot(&self) -> Snapshot {
        self.inner
            .snapshot
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default()
    }

    pub fn started_at(&self) -> u64 {
        self.inner.started_at
    }

    fn update(&self, f: impl FnOnce(&mut Snapshot)) {
        if let Ok(mut s) = self.inner.snapshot.lock() {
            f(&mut s);
        }
    }

    pub fn set_phase(&self, phase: &str) {
        self.update(|s| {
            s.phase = phase.to_string();
            s.session = None;
        });
    }

    pub fn set_connected(&self, session: &str) {
        self.update(|s| {
            s.phase = "connected".into();
            s.session = Some(session.to_string());
            s.last_error = None;
        });
    }

    pub fn set_disconnected(&self, error: Option<String>) {
        self.update(|s| {
            s.phase = "reconnecting".into();
            s.session = None;
            s.last_error = error;
            s.reconnects += 1;
        });
    }

    pub fn set_listening(&self, addr: &str) {
        self.update(|s| {
            s.phase = "listening".into();
            s.listen = Some(addr.to_string());
        });
    }
}

pub async fn wait_shutdown(control: &Control) {
    let mut stop = control.subscribe();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = wait_terminate() => {}
        _ = async {
            loop {
                let stopped = *stop.borrow();
                if stopped {
                    break;
                }
                if stop.changed().await.is_err() {
                    break;
                }
            }
        } => {}
    }
}

async fn wait_terminate() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    }
    #[cfg(not(unix))]
    {
        std::future::pending::<()>().await
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StateFile {
    role: String,
    pid: u32,
    port: u16,
    token: String,
    started_at: u64,
    log: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ControlRequest {
    token: String,
    cmd: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatusInfo {
    pub ok: bool,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub started_at: u64,
    #[serde(default)]
    pub uptime_secs: u64,
    #[serde(default)]
    pub phase: String,
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub reconnects: u64,
    #[serde(default)]
    pub log: String,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

fn state_path_for(config_path: &str) -> PathBuf {
    PathBuf::from(format!("{config_path}.state"))
}

fn log_path_for(config_path: &str) -> PathBuf {
    PathBuf::from(format!("{config_path}.log"))
}

fn read_state(path: &Path) -> Option<StateFile> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

fn write_state(path: &Path, state: &StateFile) -> Result<(), BoxError> {
    let mut text = serde_json::to_string_pretty(state)?;
    text.push('\n');
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    f.write_all(text.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    f.flush()
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

struct StateGuard(PathBuf);

impl Drop for StateGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn validate_config(role: Role, config_path: &str) -> Result<(), BoxError> {
    match role {
        Role::Client => {
            ClientConfig::load(config_path)?;
        }
        Role::Server => {
            ServerConfig::load(config_path)?;
        }
    }
    Ok(())
}

fn control_request(state: &StateFile, cmd: &str) -> Result<StatusInfo, BoxError> {
    let addr = SocketAddr::from(([127, 0, 0, 1], state.port));
    let mut stream = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(800))
        .map_err(|e| format!("connect control 127.0.0.1:{}: {e}", state.port))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let req = ControlRequest {
        token: state.token.clone(),
        cmd: cmd.to_string(),
    };
    let mut line = serde_json::to_vec(&req)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut resp = String::new();
    reader.read_line(&mut resp)?;
    if resp.trim().is_empty() {
        return Err("empty control reply".into());
    }
    serde_json::from_str(resp.trim()).map_err(|e| format!("bad control reply: {e}").into())
}

async fn send_reply(
    wr: &mut tokio::net::tcp::OwnedWriteHalf,
    info: &StatusInfo,
) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(info).map_err(std::io::Error::other)?;
    line.push(b'\n');
    wr.write_all(&line).await?;
    wr.flush().await
}

async fn handle_control_conn(
    stream: tokio::net::TcpStream,
    token: String,
    role: Role,
    control: Control,
    log: String,
) {
    let (rd, mut wr) = stream.into_split();
    let mut lines = tokio::io::BufReader::new(rd).lines();
    let line = match tokio::time::timeout(Duration::from_secs(3), lines.next_line()).await {
        Ok(Ok(Some(l))) => l,
        _ => return,
    };
    if line.len() > 4096 {
        let _ = send_reply(
            &mut wr,
            &StatusInfo {
                ok: false,
                error: Some("request too large".into()),
                ..Default::default()
            },
        )
        .await;
        return;
    }
    let req: ControlRequest = match serde_json::from_str(&line) {
        Ok(r) => r,
        Err(_) => {
            let _ = send_reply(
                &mut wr,
                &StatusInfo {
                    ok: false,
                    error: Some("bad request".into()),
                    ..Default::default()
                },
            )
            .await;
            return;
        }
    };
    if req.token != token {
        let _ = send_reply(
            &mut wr,
            &StatusInfo {
                ok: false,
                error: Some("unauthorized".into()),
                ..Default::default()
            },
        )
        .await;
        return;
    }
    match req.cmd.as_str() {
        "status" => {
            let snap = control.snapshot();
            let now = proto::now_ts();
            let info = StatusInfo {
                ok: true,
                pid: std::process::id(),
                role: role.as_str().to_string(),
                started_at: control.started_at(),
                uptime_secs: now.saturating_sub(control.started_at()),
                phase: snap.phase,
                session: snap.session,
                last_error: snap.last_error,
                reconnects: snap.reconnects,
                log,
                listen: snap.listen,
                error: None,
            };
            let _ = send_reply(&mut wr, &info).await;
        }
        "stop" => {
            let info = StatusInfo {
                ok: true,
                pid: std::process::id(),
                role: role.as_str().to_string(),
                ..Default::default()
            };
            if send_reply(&mut wr, &info).await.is_ok() {
                control.stop();
            }
        }
        _ => {
            let _ = send_reply(
                &mut wr,
                &StatusInfo {
                    ok: false,
                    error: Some("unknown command".into()),
                    ..Default::default()
                },
            )
            .await;
        }
    }
}

pub fn run_child(role: Role, config_path: &str) -> Result<(), BoxError> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_child_async(role, config_path))
}

async fn run_child_async(role: Role, config_path: &str) -> Result<(), BoxError> {
    let (cfg_client, cfg_server) = match role {
        Role::Client => (Some(ClientConfig::load(config_path)?), None),
        Role::Server => (None, Some(ServerConfig::load(config_path)?)),
    };
    let control = Control::new();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("control bind: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("control addr: {e}"))?
        .port();
    let token = crate::secure::random_hex(24);
    let state_path = state_path_for(config_path);
    let log_path = log_path_for(config_path);
    let state = StateFile {
        role: role.as_str().to_string(),
        pid: std::process::id(),
        port,
        token: token.clone(),
        started_at: proto::now_ts(),
        log: log_path.to_string_lossy().into_owned(),
    };
    write_state(&state_path, &state)?;
    let guard = StateGuard(state_path);
    log_info!("daemon ready: control=127.0.0.1:{port}");
    {
        let control = control.clone();
        let token = token.clone();
        let log = state.log.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let control = control.clone();
                        let token = token.clone();
                        let log = log.clone();
                        tokio::spawn(async move {
                            handle_control_conn(stream, token, role, control, log).await;
                        });
                    }
                    Err(e) => {
                        log_warn!("control accept failed: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });
    }
    let result = match role {
        Role::Client => client::run(cfg_client.unwrap(), control).await,
        Role::Server => server::run(cfg_server.unwrap(), control).await,
    };
    drop(guard);
    result
}

#[cfg(unix)]
fn detach(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    unsafe {
        cmd.pre_exec(|| {
            // setsid is async-signal-safe, detaches from the controlling terminal.
            let rc = libc::setsid();
            if rc == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(not(unix))]
fn detach(_cmd: &mut Command) {}

#[cfg(windows)]
fn prevent_stdio_inheritance() {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> *mut c_void;
        fn SetHandleInformation(h_object: *mut c_void, dw_mask: u32, dw_flags: u32) -> i32;
    }
    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
    let invalid = -1isize as *mut c_void;
    for id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        unsafe {
            let h = GetStdHandle(id);
            if !h.is_null() && h != invalid {
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}

#[cfg(windows)]
fn spawn_detached(cmd: &mut Command) -> std::io::Result<Child> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    let base = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP;
    // The child's stdio is redirected to the log, so inheriting the caller's
    // std handles would keep captured pipes open until the daemon exits.
    prevent_stdio_inheritance();
    cmd.creation_flags(base | CREATE_BREAKAWAY_FROM_JOB);
    match cmd.spawn() {
        Ok(child) => Ok(child),
        Err(_) => {
            cmd.creation_flags(base);
            cmd.spawn()
        }
    }
}

#[cfg(not(windows))]
fn spawn_detached(cmd: &mut Command) -> std::io::Result<Child> {
    cmd.spawn()
}

pub fn start(role: Role, config_path: &str) -> Result<ExitCode, BoxError> {
    validate_config(role, config_path)?;
    let state_path = state_path_for(config_path);
    if state_path.exists() {
        match read_state(&state_path) {
            Some(state) if state.role == role.as_str() => match control_request(&state, "status") {
                Ok(info) if info.ok => {
                    return Err(format!("already running (pid {}, log: {})", info.pid, info.log).into());
                }
                Ok(info) => {
                    return Err(format!(
                        "state file {} is active but rejected status: {}",
                        state_path.display(),
                        info.error.unwrap_or_else(|| "unknown error".into())
                    )
                    .into());
                }
                Err(_) => {
                    eprintln!(
                        "[rustunnel] WARN removing stale state file {} (pid {})",
                        state_path.display(),
                        state.pid
                    );
                    let _ = std::fs::remove_file(&state_path);
                }
            },
            Some(state) => {
                return Err(format!(
                    "state file {} belongs to {}, not {}",
                    state_path.display(),
                    state.role,
                    role.as_str()
                )
                .into());
            }
            None => {
                let _ = std::fs::remove_file(&state_path);
            }
        }
    }
    let log_path = log_path_for(config_path);
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| format!("open log {}: {e}", log_path.display()))?;
    let err_log = log
        .try_clone()
        .map_err(|e| format!("open log {}: {e}", log_path.display()))?;
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut cmd = Command::new(exe);
    cmd.arg("__daemon-run")
        .arg(role.as_str())
        .arg(config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(err_log));
    detach(&mut cmd);
    let mut child = spawn_detached(&mut cmd)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(state) = read_state(&state_path) {
            if state.role == role.as_str() {
                if let Ok(info) = control_request(&state, "status") {
                    if info.ok && info.phase != "starting" {
                        println!(
                            "started rustunnel {} (pid {}), log: {}",
                            role.as_str(),
                            info.pid,
                            info.log
                        );
                        return Ok(ExitCode::SUCCESS);
                    }
                }
            }
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                return Err(format!(
                    "child exited during startup ({status}), see log: {}",
                    log_path.display()
                )
                .into());
            }
            Ok(None) => {}
            Err(e) => return Err(format!("wait child: {e}").into()),
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "child did not become ready within 5s, see log: {}",
                log_path.display()
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn status(role: Role, config_path: &str) -> Result<ExitCode, BoxError> {
    let state_path = state_path_for(config_path);
    let Some(state) = read_state(&state_path) else {
        if state_path.exists() {
            let _ = std::fs::remove_file(&state_path);
        }
        println!("rustunnel {}: not running", role.as_str());
        return Ok(ExitCode::from(3));
    };
    if state.role != role.as_str() {
        return Err(format!(
            "state file {} belongs to {}, not {}",
            state_path.display(),
            state.role,
            role.as_str()
        )
        .into());
    }
    match control_request(&state, "status") {
        Ok(info) if info.ok => {
            print_status(&info);
            Ok(ExitCode::SUCCESS)
        }
        Ok(info) => Err(format!(
            "control channel error: {}",
            info.error.unwrap_or_else(|| "unknown".into())
        )
        .into()),
        Err(_) => {
            let _ = std::fs::remove_file(&state_path);
            println!(
                "rustunnel {}: not running (removed stale state, pid {})",
                role.as_str(),
                state.pid
            );
            Ok(ExitCode::from(3))
        }
    }
}

fn print_status(info: &StatusInfo) {
    println!(
        "rustunnel {}: running (pid {}, uptime {}s)",
        info.role, info.pid, info.uptime_secs
    );
    println!("  phase: {}", info.phase);
    if let Some(s) = &info.session {
        println!("  session: {s}");
    }
    if let Some(l) = &info.listen {
        println!("  listen: {l}");
    }
    if let Some(e) = &info.last_error {
        println!("  last_error: {e}");
    }
    if info.reconnects > 0 {
        println!("  reconnects: {}", info.reconnects);
    }
    println!("  log: {}", info.log);
}

pub fn stop(role: Role, config_path: &str) -> Result<ExitCode, BoxError> {
    let state_path = state_path_for(config_path);
    let Some(state) = read_state(&state_path) else {
        if state_path.exists() {
            let _ = std::fs::remove_file(&state_path);
        }
        println!("rustunnel {}: not running", role.as_str());
        return Ok(ExitCode::SUCCESS);
    };
    if state.role != role.as_str() {
        return Err(format!(
            "state file {} belongs to {}, not {}",
            state_path.display(),
            state.role,
            role.as_str()
        )
        .into());
    }
    match control_request(&state, "stop") {
        Ok(info) if info.ok => {}
        Ok(info) => {
            let err = info.error.unwrap_or_default();
            if err == "unauthorized" {
                return Err(format!("state token mismatch for {}", state_path.display()).into());
            }
            return Err(format!("stop failed: {err}").into());
        }
        Err(_) => {
            let _ = std::fs::remove_file(&state_path);
            println!(
                "rustunnel {}: not running (removed stale state, pid {})",
                role.as_str(),
                state.pid
            );
            return Ok(ExitCode::SUCCESS);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if !state_path.exists() {
            println!("rustunnel {}: stopped (pid {})", role.as_str(), state.pid);
            return Ok(ExitCode::SUCCESS);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(format!(
        "timed out waiting for pid {} to exit (state: {})",
        state.pid,
        state_path.display()
    )
    .into())
}

pub fn restart(role: Role, config_path: &str) -> Result<ExitCode, BoxError> {
    let _ = stop(role, config_path)?;
    start(role, config_path)
}
