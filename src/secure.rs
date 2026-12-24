use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use ring::aead::{self, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const HELLO_LEN: usize = 64;
const MAX_FRAME_LEN: usize = 0xFFFF;
const MIN_FRAME_LEN: usize = 18; // inner 2-byte data length + 16-byte AEAD tag
const MAX_DATA_CHUNK: usize = 16 * 1024;
const MAX_PADDING: usize = 96;

fn crypto_err(e: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("crypto error: {e:?}"))
}

struct KeyLen(usize);

impl hkdf::KeyType for KeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn derive_keys(token: &[u8], nonce: &[u8; 32]) -> io::Result<([u8; 32], [u8; 32])> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, nonce);
    let prk = salt.extract(token);
    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    prk.expand(&[b"rustunnel-v1 c2s".as_slice()], KeyLen(32))
        .map_err(crypto_err)?
        .fill(&mut c2s)
        .map_err(crypto_err)?;
    prk.expand(&[b"rustunnel-v1 s2c".as_slice()], KeyLen(32))
        .map_err(crypto_err)?
        .fill(&mut s2c)
        .map_err(crypto_err)?;
    Ok((c2s, s2c))
}

fn auth_mac(token: &[u8], nonce: &[u8; 32]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, token);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(b"rustunnel-auth-v1");
    ctx.update(nonce);
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn make_nonce(ctr: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&ctr.to_be_bytes());
    Nonce::assume_unique_for_key(n)
}

fn make_key(bytes: &[u8; 32]) -> io::Result<LessSafeKey> {
    let unbound = UnboundKey::new(&aead::AES_256_GCM, bytes).map_err(crypto_err)?;
    Ok(LessSafeKey::new(unbound))
}

pub fn random_u32() -> u32 {
    let rng = SystemRandom::new();
    let mut b = [0u8; 4];
    let _ = rng.fill(&mut b);
    u32::from_le_bytes(b)
}

pub fn random_hex(n: usize) -> String {
    let rng = SystemRandom::new();
    let mut buf = vec![0u8; n];
    let _ = rng.fill(&mut buf);
    use std::fmt::Write;
    let mut out = String::with_capacity(n * 2);
    for b in buf {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub struct SecureStream<S> {
    inner: S,
    rx_key: LessSafeKey,
    rx_ctr: u64,
    tx_key: LessSafeKey,
    tx_ctr: u64,
    rng: SystemRandom,
    rd_enc: Vec<u8>,
    rd_hdr: Option<usize>,
    rd_plain: Vec<u8>,
    rd_plain_off: usize,
    wr_out: Vec<u8>,
    wr_off: usize,
}

impl<S> SecureStream<S> {
    fn new(inner: S, rx: &[u8; 32], tx: &[u8; 32]) -> io::Result<Self> {
        Ok(Self {
            inner,
            rx_key: make_key(rx)?,
            rx_ctr: 0,
            tx_key: make_key(tx)?,
            tx_ctr: 0,
            rng: SystemRandom::new(),
            rd_enc: Vec::with_capacity(32 * 1024),
            rd_hdr: None,
            rd_plain: Vec::new(),
            rd_plain_off: 0,
            wr_out: Vec::new(),
            wr_off: 0,
        })
    }
}

pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut inner: S,
    token: &[u8],
) -> io::Result<SecureStream<S>> {
    let rng = SystemRandom::new();
    let mut nonce = [0u8; 32];
    rng.fill(&mut nonce).map_err(crypto_err)?;
    let mac = auth_mac(token, &nonce);
    let mut hello = [0u8; HELLO_LEN];
    hello[..32].copy_from_slice(&nonce);
    hello[32..].copy_from_slice(&mac);
    inner.write_all(&hello).await?;
    inner.flush().await?;
    let (c2s, s2c) = derive_keys(token, &nonce)?;
    SecureStream::new(inner, &s2c, &c2s)
}

pub async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut inner: S,
    token: &[u8],
) -> io::Result<Option<SecureStream<S>>> {
    let mut hello = [0u8; HELLO_LEN];
    inner.read_exact(&mut hello).await?;
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&hello[..32]);
    let mac = auth_mac(token, &nonce);
    let mut diff = 0u8;
    for (a, b) in mac.iter().zip(hello[32..].iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Ok(None);
    }
    let (c2s, s2c) = derive_keys(token, &nonce)?;
    Ok(Some(SecureStream::new(inner, &c2s, &s2c)?))
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SecureStream<S> {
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
            if me.rd_plain_off < me.rd_plain.len() {
                let avail = &me.rd_plain[me.rd_plain_off..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                me.rd_plain_off += n;
                if me.rd_plain_off >= me.rd_plain.len() {
                    me.rd_plain.clear();
                    me.rd_plain_off = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if me.rd_hdr.is_none() && me.rd_enc.len() >= 2 {
                let len = u16::from_be_bytes([me.rd_enc[0], me.rd_enc[1]]) as usize;
                if !(MIN_FRAME_LEN..=MAX_FRAME_LEN).contains(&len) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "bad frame length",
                    )));
                }
                me.rd_enc.drain(..2);
                me.rd_hdr = Some(len);
            }
            if let Some(len) = me.rd_hdr {
                if me.rd_enc.len() >= len {
                    let mut body: Vec<u8> = me.rd_enc.drain(..len).collect();
                    me.rd_hdr = None;
                    let nonce = make_nonce(me.rx_ctr);
                    me.rx_ctr = match me.rx_ctr.checked_add(1) {
                        Some(v) => v,
                        None => return Poll::Ready(Err(io::Error::other("nonce overflow"))),
                    };
                    let plain = match me
                        .rx_key
                        .open_in_place(nonce, aead::Aad::empty(), &mut body)
                    {
                        Ok(p) => p,
                        Err(e) => return Poll::Ready(Err(crypto_err(e))),
                    };
                    let plen = plain.len();
                    if plen < 2 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "short frame",
                        )));
                    }
                    let dlen = u16::from_be_bytes([plain[0], plain[1]]) as usize;
                    if 2 + dlen > plen {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "bad inner length",
                        )));
                    }
                    me.rd_plain.clear();
                    me.rd_plain_off = 0;
                    me.rd_plain.extend_from_slice(&plain[2..2 + dlen]);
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
                        if me.rd_enc.is_empty()
                            && me.rd_hdr.is_none()
                            && me.rd_plain_off >= me.rd_plain.len()
                        {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "connection closed mid-frame",
                        )));
                    }
                    me.rd_enc.extend_from_slice(&tmp[..n]);
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SecureStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        while me.wr_off < me.wr_out.len() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.wr_out[me.wr_off..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => me.wr_off += n,
            }
        }
        me.wr_out.clear();
        me.wr_off = 0;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let dlen = buf.len().min(MAX_DATA_CHUNK);
        let pad = {
            let mut rnd = [0u8; 1];
            me.rng.fill(&mut rnd).map_err(crypto_err)?;
            (rnd[0] as usize) % (MAX_PADDING + 1)
        };
        let mut plain = Vec::with_capacity(2 + dlen + pad);
        plain.extend_from_slice(&(dlen as u16).to_be_bytes());
        plain.extend_from_slice(&buf[..dlen]);
        if pad > 0 {
            let mut pad_bytes = [0u8; MAX_PADDING];
            me.rng.fill(&mut pad_bytes[..pad]).map_err(crypto_err)?;
            plain.extend_from_slice(&pad_bytes[..pad]);
        }
        let nonce = make_nonce(me.tx_ctr);
        me.tx_ctr = match me.tx_ctr.checked_add(1) {
            Some(v) => v,
            None => return Poll::Ready(Err(io::Error::other("nonce overflow"))),
        };
        me.tx_key
            .seal_in_place_append_tag(nonce, aead::Aad::empty(), &mut plain)
            .map_err(crypto_err)?;
        let clen = plain.len();
        let mut out = Vec::with_capacity(2 + clen);
        out.extend_from_slice(&(clen as u16).to_be_bytes());
        out.extend_from_slice(&plain);
        me.wr_out = out;
        me.wr_off = 0;
        while me.wr_off < me.wr_out.len() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.wr_out[me.wr_off..]) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => me.wr_off += n,
                Poll::Ready(Err(_)) | Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(dlen))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        while me.wr_off < me.wr_out.len() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.wr_out[me.wr_off..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => me.wr_off += n,
            }
        }
        me.wr_out.clear();
        me.wr_off = 0;
        Pin::new(&mut me.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        while me.wr_off < me.wr_out.len() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.wr_out[me.wr_off..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => me.wr_off += n,
            }
        }
        me.wr_out.clear();
        me.wr_off = 0;
        match Pin::new(&mut me.inner).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut me.inner).poll_shutdown(cx)
    }
}
