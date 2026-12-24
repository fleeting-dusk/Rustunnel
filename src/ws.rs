use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAX_WS_PAYLOAD: usize = 64 * 1024;
const MAX_HTTP_HEAD: usize = 16 * 1024;
const MAGIC_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const DECOY_HTML: &str = "<!doctype html>\n<html>\n<head>\n<title>Welcome to nginx!</title>\n</head>\n<body>\n<h1>Welcome to nginx!</h1>\n<p>If you see this page, the nginx web server is successfully installed and working. Further configuration is required.</p>\n</body>\n</html>\n";

pub fn is_http_prefix(data: &[u8]) -> bool {
    const METHODS: [&[u8]; 9] = [
        b"GET ", b"POST", b"HEAD", b"PUT ", b"OPTI", b"DELE", b"CONN", b"TRAC", b"PATC",
    ];
    METHODS.iter().any(|m| data.starts_with(m))
}

pub fn default_decoy() -> &'static str {
    DECOY_HTML
}

pub async fn write_decoy<S: AsyncWrite + Unpin>(s: &mut S, body: &str) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    s.write_all(resp.as_bytes()).await?;
    s.flush().await?;
    let _ = s.shutdown().await;
    Ok(())
}

pub async fn write_not_found<S: AsyncWrite + Unpin>(s: &mut S) -> io::Result<()> {
    const PAGE: &str = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n";
    let resp = format!(
        "HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        PAGE.len(),
        PAGE
    );
    s.write_all(resp.as_bytes()).await?;
    s.flush().await?;
    let _ = s.shutdown().await;
    Ok(())
}

fn accept_for(key: &str) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(key.as_bytes());
    ctx.update(MAGIC_GUID.as_bytes());
    let digest = ctx.finish();
    base64_encode(digest.as_ref())
}

fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(T[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(T[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

async fn read_http_head<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        let n = s.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "eof during http handshake",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
            let rest = buf[pos + 4..].to_vec();
            return Ok((head, rest));
        }
        if buf.len() > MAX_HTTP_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "http head too large",
            ));
        }
    }
}

pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut inner: S,
    host: &str,
    path: &str,
) -> io::Result<WsStream<S>> {
    let mut raw_key = [0u8; 16];
    SystemRandom::new()
        .fill(&mut raw_key)
        .map_err(|_| io::Error::other("rng error"))?;
    let key = base64_encode(&raw_key);
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    inner.write_all(req.as_bytes()).await?;
    inner.flush().await?;
    let (head, rest) = read_http_head(&mut inner).await?;
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    if !status.starts_with("HTTP/1.1 101") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("websocket upgrade rejected: {status}"),
        ));
    }
    let expected = accept_for(&key);
    let mut accept_ok = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("sec-websocket-accept") && v.trim() == expected {
                accept_ok = true;
            }
        }
    }
    if !accept_ok {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad Sec-WebSocket-Accept",
        ));
    }
    Ok(WsStream::new(inner, true, rest))
}

pub async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut inner: S,
    path: &str,
    decoy_body: &str,
) -> io::Result<Option<WsStream<S>>> {
    let (head, rest) = read_http_head(&mut inner).await?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let req_path = parts.next().unwrap_or("");
    let mut upgrade_ok = false;
    let mut version_ok = false;
    let mut key: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim();
            match k.as_str() {
                "upgrade" => {
                    if v.eq_ignore_ascii_case("websocket") {
                        upgrade_ok = true;
                    }
                }
                "sec-websocket-key" => key = Some(v.to_string()),
                "sec-websocket-version" => {
                    if v == "13" {
                        version_ok = true;
                    }
                }
                _ => {}
            }
        }
    }
    let path_ok = req_path.split('?').next().unwrap_or("") == path;
    let valid = method == "GET" && path_ok && upgrade_ok && version_ok && key.is_some();
    if !valid {
        write_decoy(&mut inner, decoy_body).await?;
        return Ok(None);
    }
    let accept = accept_for(key.as_deref().unwrap_or(""));
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    inner.write_all(resp.as_bytes()).await?;
    inner.flush().await?;
    Ok(Some(WsStream::new(inner, false, rest)))
}

struct FrameState {
    opcode: u8,
    masked: bool,
    mask: [u8; 4],
    remaining: usize,
}

fn parse_frame_header(data: &[u8]) -> io::Result<Option<(usize, FrameState)>> {
    if data.len() < 2 {
        return Ok(None);
    }
    let opcode = data[0] & 0x0f;
    let masked = data[1] & 0x80 != 0;
    let len7 = data[1] & 0x7f;
    let mut idx = 2usize;
    let remaining: usize = match len7 {
        126 => {
            if data.len() < 4 {
                return Ok(None);
            }
            idx = 4;
            u16::from_be_bytes([data[2], data[3]]) as usize
        }
        127 => {
            if data.len() < 10 {
                return Ok(None);
            }
            let v = u64::from_be_bytes(data[2..10].try_into().unwrap());
            if v > MAX_WS_PAYLOAD as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "websocket frame too large",
                ));
            }
            idx = 10;
            v as usize
        }
        n => n as usize,
    };
    let mut mask = [0u8; 4];
    if masked {
        if data.len() < idx + 4 {
            return Ok(None);
        }
        mask.copy_from_slice(&data[idx..idx + 4]);
        idx += 4;
    }
    Ok(Some((
        idx,
        FrameState {
            opcode,
            masked,
            mask,
            remaining,
        },
    )))
}

fn frame_header(opcode: u8, len: usize, masked: bool) -> Vec<u8> {
    let mut hdr = Vec::with_capacity(14);
    hdr.push(0x80 | (opcode & 0x0f));
    let mbit = if masked { 0x80u8 } else { 0u8 };
    if len < 126 {
        hdr.push(mbit | len as u8);
    } else if len <= 0xFFFF {
        hdr.push(mbit | 126);
        hdr.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        hdr.push(mbit | 127);
        hdr.extend_from_slice(&(len as u64).to_be_bytes());
    }
    hdr
}

pub struct WsStream<S> {
    inner: S,
    client: bool,
    rng: SystemRandom,
    raw: Vec<u8>,
    raw_off: usize,
    payload: Vec<u8>,
    payload_off: usize,
    frame: Option<FrameState>,
    out: Vec<u8>,
    out_off: usize,
    eof: bool,
    inner_eof: bool,
    close_sent: bool,
}

impl<S> WsStream<S> {
    fn new(inner: S, client: bool, pending_raw: Vec<u8>) -> Self {
        Self {
            inner,
            client,
            rng: SystemRandom::new(),
            raw: pending_raw,
            raw_off: 0,
            payload: Vec::new(),
            payload_off: 0,
            frame: None,
            out: Vec::new(),
            out_off: 0,
            eof: false,
            inner_eof: false,
            close_sent: false,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    fn queue_frame(&mut self, opcode: u8, data: &[u8]) {
        let masked = self.client;
        self.out
            .extend_from_slice(&frame_header(opcode, data.len(), masked));
        if masked {
            let mut key = [0u8; 4];
            let _ = self.rng.fill(&mut key);
            self.out.extend_from_slice(&key);
            for (i, b) in data.iter().enumerate() {
                self.out.push(b ^ key[i & 3]);
            }
        } else {
            self.out.extend_from_slice(data);
        }
    }

    fn drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_off < self.out.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out[self.out_off..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(n)) => self.out_off += n,
            }
        }
        self.out.clear();
        self.out_off = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if let Poll::Ready(Err(e)) = me.drain_out(cx) {
                return Poll::Ready(Err(e));
            }
            if me.payload_off < me.payload.len() {
                let avail = &me.payload[me.payload_off..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                me.payload_off += n;
                if me.payload_off == me.payload.len() {
                    me.payload.clear();
                    me.payload_off = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if me.eof || me.inner_eof {
                return Poll::Ready(Ok(()));
            }
            if me.frame.is_none() {
                match parse_frame_header(&me.raw[me.raw_off..]) {
                    Ok(Some((hdr_len, st))) => {
                        me.raw_off += hdr_len;
                        me.frame = Some(st);
                    }
                    Ok(None) => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
            if let Some(st) = me.frame.as_ref() {
                let need = st.remaining;
                if me.raw.len() - me.raw_off >= need {
                    let st = me.frame.take().unwrap();
                    let mut data = me.raw[me.raw_off..me.raw_off + need].to_vec();
                    me.raw_off += need;
                    if me.raw_off == me.raw.len() {
                        me.raw.clear();
                        me.raw_off = 0;
                    }
                    if st.masked {
                        for (i, b) in data.iter_mut().enumerate() {
                            *b ^= st.mask[i & 3];
                        }
                    }
                    match st.opcode {
                        0x0 | 0x1 | 0x2 => {
                            me.payload = data;
                            me.payload_off = 0;
                        }
                        0x9 => me.queue_frame(0xA, &data),
                        0x8 => {
                            me.eof = true;
                            me.queue_frame(0x8, &[]);
                        }
                        _ => {}
                    }
                    continue;
                }
            }
            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut me.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        me.inner_eof = true;
                        continue;
                    }
                    me.raw.extend_from_slice(&tmp[..n]);
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        match me.drain_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(16 * 1024);
        me.queue_frame(0x2, &buf[..n]);
        match me.drain_out(cx) {
            Poll::Pending => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        match me.drain_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut me.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if !me.close_sent {
            me.close_sent = true;
            me.queue_frame(0x8, &[]);
        }
        match me.drain_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        match Pin::new(&mut me.inner).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut me.inner).poll_shutdown(cx)
    }
}
