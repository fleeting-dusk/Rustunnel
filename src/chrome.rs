use std::io::{self, Read, Write};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use ring::rand::{SecureRandom, SystemRandom};
use shaped_rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use shaped_rustls::client::{
    CapturesClientHello, ClientHelloAdvertisedCipherSuites, ClientHelloAlpnProtocols,
    ClientHelloContext, ClientHelloCustomizer, ClientHelloExactExtension,
    ClientHelloExactExtensions, ClientHelloExtensionOrder, ClientHelloForcedExtensions,
    ClientHelloGreaseExtension, ClientHelloGreasePlan, ClientHelloKeySharePlan, ClientHelloPlan,
    ClientHelloRawExtension, ClientHelloRawExtensions, ClientHelloRawKeyShare,
    ClientHelloRawKeyShares,
};
use shaped_rustls::crypto::WebPkiSupportedAlgorithms;
use shaped_rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use shaped_rustls::{
    CipherSuite, ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError,
    NamedGroup, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use crate::tls;
use crate::BoxError;

pub const EXT_ALPS: u16 = 0x44cd;
pub const EXT_TRUST_ANCHORS: u16 = 0xca34;

const CHROME_CIPHERS: [CipherSuite; 15] = [
    CipherSuite::TLS13_AES_128_GCM_SHA256,
    CipherSuite::TLS13_AES_256_GCM_SHA384,
    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
    CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_RSA_WITH_AES_256_GCM_SHA384,
    CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
    CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA,
];

const REAL_EXTENSIONS: [u16; 17] = [
    0x0000, // server_name, dropped by rustls when the target is an IP literal
    0x002b, // supported_versions
    0x0017, // extended_master_secret
    0x44cd, // application_settings
    0x000d, // signature_algorithms
    0x000a, // supported_groups
    0xca34, // trust_anchors
    0x000b, // ec_point_formats
    0x0010, // application_layer_protocol_negotiation
    0x0005, // status_request
    0xff01, // renegotiation_info
    0x001b, // compress_certificate
    0xfe0d, // encrypted_client_hello (grease)
    0x0012, // signed_certificate_timestamp
    0x002d, // psk_key_exchange_modes
    0x0023, // session_ticket
    0x0033, // key_share
];

// Hash prefixes of the roots Chrome 159 trusts, captured from a real ClientHello.
const TRUST_ANCHORS: [u8; 186] = [
    0x00, 0xb8, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x01, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x06, 0x05, 0x82,
    0xdf, 0x13, 0x02, 0x0d, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0e, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0f,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x12, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x13, 0x05, 0x82, 0xdf, 0x13,
    0x02, 0x14, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07, 0x08, 0x83, 0x9a, 0x64, 0x8c,
    0x9b, 0x2d, 0x01, 0x08, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09, 0x08, 0x83, 0x9a,
    0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b, 0x08,
    0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01,
    0x0d, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b,
    0x2d, 0x01, 0x13, 0x04, 0xd6, 0x79, 0x09, 0x01, 0x04, 0xd6, 0x79, 0x09, 0x04, 0x04, 0xd6, 0x79,
    0x09, 0x05, 0x04, 0xd6, 0x79, 0x09, 0x06, 0x04, 0xd6, 0x79, 0x09, 0x07, 0x04, 0xd6, 0x79, 0x09,
    0x08, 0x04, 0xd6, 0x79, 0x09, 0x0a, 0x04, 0xd6, 0x79, 0x09, 0x0b, 0x04, 0xd6, 0x79, 0x09, 0x0c,
    0x04, 0xd6, 0x79, 0x09, 0x0d, 0x04, 0xd6, 0x79, 0x09, 0x0f,
];

#[derive(Debug, Default)]
pub struct HelloCapture {
    bytes: Mutex<Option<Vec<u8>>>,
}

#[allow(dead_code)]
impl HelloCapture {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn peek(&self) -> Option<Vec<u8>> {
        self.bytes.lock().ok().and_then(|g| g.clone())
    }
}

impl CapturesClientHello for HelloCapture {
    fn capture_client_hello(&self, bytes: &[u8]) -> Result<(), TlsError> {
        if let Ok(mut g) = self.bytes.lock() {
            *g = Some(bytes.to_vec());
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct ChromeFp {
    capture: Option<Arc<HelloCapture>>,
}

impl ChromeFp {
    pub fn new(capture: Option<Arc<HelloCapture>>) -> Self {
        Self { capture }
    }
}

fn rng_fill(rng: &SystemRandom, buf: &mut [u8]) -> Result<(), TlsError> {
    rng.fill(buf)
        .map_err(|_| TlsError::General("chrome-fp: rng failure".into()))
}

fn rand_u32(rng: &SystemRandom) -> Result<u32, TlsError> {
    let mut b = [0u8; 4];
    rng_fill(rng, &mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn random_grease(rng: &SystemRandom) -> Result<u16, TlsError> {
    let n = (rand_u32(rng)? & 0x0f) as u8;
    let v = (n << 4) | 0x0a;
    Ok(u16::from_be_bytes([v, v]))
}

fn build_plan(capture: Option<&Arc<HelloCapture>>) -> Result<ClientHelloPlan, TlsError> {
    let rng = SystemRandom::new();
    let g_cipher = random_grease(&rng)?;
    let g_version = random_grease(&rng)?;
    let g_sig = random_grease(&rng)?;
    let g_group = random_grease(&rng)?;
    let g_first = random_grease(&rng)?;
    let mut g_last = random_grease(&rng)?;
    while g_last == g_first {
        g_last = random_grease(&rng)?;
    }

    let mut ech_enc = [0u8; 32];
    rng_fill(&rng, &mut ech_enc)?;
    let mut config_id = [0u8; 1];
    rng_fill(&rng, &mut config_id)?;
    let ech_payload_len = 144 + 32 * (rand_u32(&rng)? % 4) as usize;
    let mut ech = Vec::with_capacity(42 + ech_payload_len);
    ech.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01, config_id[0], 0x00, 0x20]);
    ech.extend_from_slice(&ech_enc);
    ech.extend_from_slice(&(ech_payload_len as u16).to_be_bytes());
    let mut ech_body = vec![0u8; ech_payload_len];
    rng_fill(&rng, &mut ech_body)?;
    ech.extend_from_slice(&ech_body);

    let mut supported_versions = vec![0x06];
    supported_versions.extend_from_slice(&g_version.to_be_bytes());
    supported_versions.extend_from_slice(&[0x03, 0x04, 0x03, 0x03]);

    let mut sig_algs = Vec::with_capacity(26);
    sig_algs.extend_from_slice(&24u16.to_be_bytes());
    sig_algs.extend_from_slice(&g_sig.to_be_bytes());
    for scheme in [
        0x0904u16, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ] {
        sig_algs.extend_from_slice(&scheme.to_be_bytes());
    }

    let mut groups = vec![0x00, 0x0a];
    groups.extend_from_slice(&g_group.to_be_bytes());
    groups.extend_from_slice(&[0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]);

    let exact = ClientHelloExactExtensions::try_from(vec![
        ClientHelloExactExtension::new(0x002b, supported_versions)?,
        ClientHelloExactExtension::new(0x0017, Vec::new())?,
        ClientHelloExactExtension::new(0x000d, sig_algs)?,
        ClientHelloExactExtension::new(0x000a, groups)?,
        ClientHelloExactExtension::new(0x000b, vec![0x01, 0x00])?,
        ClientHelloExactExtension::new(0x0005, vec![0x01, 0x00, 0x00, 0x00, 0x00])?,
        ClientHelloExactExtension::new(0x001b, vec![0x02, 0x00, 0x02])?,
        ClientHelloExactExtension::new(0x002d, vec![0x01, 0x01])?,
        ClientHelloExactExtension::new(0xfe0d, ech)?,
    ])?;
    let raw = ClientHelloRawExtensions::try_from(vec![
        ClientHelloRawExtension::new(EXT_ALPS, vec![0x00, 0x03, 0x02, b'h', b'2'])?,
        ClientHelloRawExtension::new(EXT_TRUST_ANCHORS, TRUST_ANCHORS.to_vec())?,
    ])?;

    let alpn = ClientHelloAlpnProtocols::try_from(vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
    let ciphers = ClientHelloAdvertisedCipherSuites::try_from(CHROME_CIPHERS.to_vec())?;
    let key_share_plan = ClientHelloKeySharePlan::try_from(vec![NamedGroup::X25519])?;

    let mut hybrid = vec![0u8; 1216];
    rng_fill(&rng, &mut hybrid)?;
    // Insertion order is [MLKEM at 0, GREASE at 0] so the final list is
    // [GREASE, X25519MLKEM768, X25519]. Chrome uses the same GREASE group
    // in supported_groups and in key_share, so it is derived from g_group.
    let raw_key_shares = ClientHelloRawKeyShares::try_from(vec![
        ClientHelloRawKeyShare::new_at(0, NamedGroup::X25519MLKEM768, hybrid)?,
        ClientHelloRawKeyShare::new_at(0, NamedGroup::from(g_group), vec![0u8])?,
    ])?;

    let forced = ClientHelloForcedExtensions::new()
        .with_renegotiation_info_empty()
        .with_signed_certificate_timestamp_empty()
        .with_session_ticket_request();

    let mut order_types = REAL_EXTENSIONS.to_vec();
    for i in (1..order_types.len()).rev() {
        let j = (rand_u32(&rng)? as usize) % (i + 1);
        order_types.swap(i, j);
    }
    let order_len = order_types.len();
    let order = ClientHelloExtensionOrder::try_from(order_types)?;

    let grease = ClientHelloGreasePlan::new(g_cipher)?
        .with_cipher_suite_position(0)
        .with_extension(ClientHelloGreaseExtension::new(g_first, 0, Vec::new())?)?
        .with_extension(ClientHelloGreaseExtension::new(g_last, order_len, vec![0u8])?)?;

    let mut plan = ClientHelloPlan::new()
        .with_extension_order(order)
        .with_forced_extensions(forced)
        .with_alpn_protocols(alpn)
        .with_advertised_cipher_suites(ciphers)
        .with_key_share_plan(key_share_plan)
        .with_raw_key_shares(raw_key_shares)
        .with_exact_extensions(exact)
        .with_raw_extensions(raw)
        .with_grease(grease);
    if let Some(cap) = capture {
        plan = plan.with_capture(cap.clone());
    }
    Ok(plan)
}

impl ClientHelloCustomizer for ChromeFp {
    fn build_client_hello_plan(
        &self,
        _context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, TlsError> {
        build_plan(self.capture.as_ref()).map(Some)
    }
}

#[allow(deprecated)]
pub fn client_config(fingerprint_hex: &str, fp: ChromeFp) -> Result<Arc<ClientConfig>, BoxError> {
    let expected = tls::parse_fingerprint(fingerprint_hex)?;
    let provider = Arc::new(shaped_rustls::crypto::ring::default_provider());
    let algs = provider.signature_verification_algorithms.clone();
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&shaped_rustls::version::TLS13])
        .map_err(|e| format!("tls versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(FpVerifier { expected, algs }))
        .with_no_client_auth();
    cfg.client_hello_customizer = Some(Arc::new(fp));
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct FpVerifier {
    expected: [u8; 32],
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for FpVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let digest = ring::digest::digest(&ring::digest::SHA256, end_entity.as_ref());
        let mut diff = 0u8;
        for (a, b) in digest.as_ref().iter().zip(self.expected.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General(
                "server certificate fingerprint mismatch".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        shaped_rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        shaped_rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

pub struct ChromeConnector {
    cfg: Arc<ClientConfig>,
}

impl ChromeConnector {
    pub fn new(fingerprint_hex: &str) -> Result<Self, BoxError> {
        Ok(Self {
            cfg: client_config(fingerprint_hex, ChromeFp::new(None))?,
        })
    }

    pub async fn connect(
        &self,
        server_name: ServerName<'static>,
        tcp: TcpStream,
    ) -> io::Result<ChromeStream> {
        let conn = ClientConnection::new(self.cfg.clone(), server_name)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("tls init: {e}")))?;
        let mut stream = ChromeStream {
            conn,
            tcp,
            out: Vec::new(),
            out_off: 0,
            inbuf: Vec::new(),
            in_off: 0,
            tcp_eof: false,
            close_sent: false,
        };
        stream.extract_out()?;
        let mut tmp = [0u8; 16 * 1024];
        while stream.conn.is_handshaking() {
            stream.flush_out().await?;
            let n = stream.tcp.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "tls handshake: eof",
                ));
            }
            stream.inbuf.extend_from_slice(&tmp[..n]);
            stream.feed_in()?;
        }
        stream.flush_out().await?;
        Ok(stream)
    }
}

struct VecSink<'a>(&'a mut Vec<u8>);

impl io::Write for VecSink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        let mut total = 0;
        for b in bufs {
            self.0.extend_from_slice(b);
            total += b.len();
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct ChromeStream {
    conn: ClientConnection,
    tcp: TcpStream,
    out: Vec<u8>,
    out_off: usize,
    inbuf: Vec<u8>,
    in_off: usize,
    tcp_eof: bool,
    close_sent: bool,
}

impl ChromeStream {
    fn extract_out(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            let mut sink = VecSink(&mut self.out);
            let n = self.conn.write_tls(&mut sink)?;
            if n == 0 {
                break;
            }
        }
        Ok(())
    }

    // Feeds buffered ciphertext into rustls until plaintext is available or the
    // buffer runs out. rustls caps its received-plaintext buffer at 16 KiB, so
    // unconsumed bytes must stay in `inbuf` until the reader drains them.
    fn feed_in(&mut self) -> io::Result<()> {
        while self.in_off < self.inbuf.len() {
            let n = {
                let mut cursor = io::Cursor::new(&self.inbuf[self.in_off..]);
                self.conn.read_tls(&mut cursor)?
            };
            if n == 0 {
                break;
            }
            self.in_off += n;
            let state = self
                .conn
                .process_new_packets()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            self.extract_out()?;
            if state.plaintext_bytes_to_read() > 0 {
                break;
            }
        }
        if self.in_off == self.inbuf.len() {
            self.inbuf.clear();
            self.in_off = 0;
        }
        Ok(())
    }

    fn drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_off < self.out.len() {
            match Pin::new(&mut self.tcp).poll_write(cx, &self.out[self.out_off..]) {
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

    // Non-blocking drain used from poll_read: does not register a write waker,
    // so a reading task can never steal write-ready wakeups from a writer task
    // polling the same socket concurrently.
    fn try_drain_out(&mut self) -> io::Result<()> {
        while self.out_off < self.out.len() {
            match self.tcp.try_write(&self.out[self.out_off..]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => self.out_off += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(e),
            }
        }
        self.out.clear();
        self.out_off = 0;
        Ok(())
    }

    async fn flush_out(&mut self) -> io::Result<()> {
        if self.out_off < self.out.len() {
            self.tcp.write_all(&self.out[self.out_off..]).await?;
            self.out.clear();
            self.out_off = 0;
        }
        Ok(())
    }
}

impl AsyncRead for ChromeStream {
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
            me.try_drain_out()?;
            let res = {
                let dst = buf.initialize_unfilled();
                Read::read(&mut me.conn.reader(), dst)
            };
            match res {
                Ok(n) if n > 0 => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Ok(_) => return Poll::Ready(Ok(())),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            if me.in_off < me.inbuf.len() {
                me.feed_in()?;
                continue;
            }
            if me.tcp_eof {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "tls: unexpected eof",
                )));
            }
            let mut tmp = [0u8; 16 * 1024];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut me.tcp).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        me.tcp_eof = true;
                        let _ = me.conn.read_tls(&mut io::empty());
                        me.conn
                            .process_new_packets()
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        me.extract_out()?;
                    } else {
                        me.inbuf.extend_from_slice(&tmp[..n]);
                        me.feed_in()?;
                    }
                }
            }
        }
    }
}

impl AsyncWrite for ChromeStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match me.drain_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let n = match Write::write(&mut me.conn.writer(), buf) {
            Ok(n) => n,
            Err(e) => return Poll::Ready(Err(e)),
        };
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        me.extract_out()?;
        if let Poll::Ready(Err(e)) = me.drain_out(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        match me.drain_out(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Pin::new(&mut me.tcp).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if !me.close_sent {
            me.close_sent = true;
            me.conn.send_close_notify();
            me.extract_out()?;
        }
        match me.drain_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut me.tcp).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shaped_rustls::pki_types::ServerName;

    const FP: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    const REAL_EXTS: [u16; 16] = [
        0x002b, 0x0017, 0x44cd, 0x000d, 0x000a, 0x000b, 0x0010, 0x0005, 0xff01, 0x001b, 0xfe0d,
        0x0012, 0x002d, 0x0023, 0x0033, 0xca34,
    ];

    struct Parsed {
        ciphers: Vec<u16>,
        exts: Vec<(u16, Vec<u8>)>,
    }

    impl Parsed {
        fn ext(&self, ty: u16) -> &[u8] {
            self.exts
                .iter()
                .find(|(t, _)| *t == ty)
                .map(|(_, v)| v.as_slice())
                .unwrap_or_else(|| panic!("missing extension {ty:#06x}"))
        }
    }

    fn is_grease(v: u16) -> bool {
        (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
    }

    fn be16(b: &[u8]) -> u16 {
        u16::from_be_bytes([b[0], b[1]])
    }

    fn parse_client_hello(hs: &[u8]) -> Parsed {
        assert_eq!(hs[0], 0x01);
        let body_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
        assert_eq!(hs.len(), 4 + body_len);
        let body = &hs[4..];
        assert_eq!(&body[0..2], &[0x03, 0x03]);
        let mut off = 2 + 32;
        let sid_len = body[off] as usize;
        assert_eq!(sid_len, 32);
        off += 1 + sid_len;
        let cs_len = be16(&body[off..off + 2]) as usize;
        off += 2;
        let ciphers = body[off..off + cs_len]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        off += cs_len;
        let comp_len = body[off] as usize;
        assert_eq!(comp_len, 1);
        assert_eq!(body[off + 1], 0);
        off += 1 + comp_len;
        let ext_len = be16(&body[off..off + 2]) as usize;
        off += 2;
        let end = off + ext_len;
        assert_eq!(end, body.len());
        let mut exts = Vec::new();
        while off < end {
            let ty = be16(&body[off..off + 2]);
            let len = be16(&body[off + 2..off + 4]) as usize;
            off += 4;
            exts.push((ty, body[off..off + len].to_vec()));
            off += len;
        }
        Parsed { ciphers, exts }
    }

    fn capture_hello(host: &str) -> Parsed {
        let cap = Arc::new(HelloCapture::new());
        let cfg = client_config(FP, ChromeFp::new(Some(cap.clone()))).unwrap();
        let name = ServerName::try_from(host.to_string()).unwrap();
        let mut conn = ClientConnection::new(cfg, name).unwrap();
        let mut wire = Vec::new();
        {
            let mut sink = VecSink(&mut wire);
            while conn.wants_write() {
                assert!(conn.write_tls(&mut sink).unwrap() > 0);
            }
        }
        assert_eq!(&wire[0..3], &[0x16, 0x03, 0x01]);
        let rec_len = be16(&wire[3..5]) as usize;
        let hs = cap.peek().expect("client hello was not captured");
        assert_eq!(hs.len(), rec_len);
        assert_eq!(&hs[..], &wire[5..5 + rec_len]);
        parse_client_hello(&hs)
    }

    fn check_chrome_body(p: &Parsed) {
        let n = p.exts.len();
        let g_first = p.exts[0].0;
        let g_last = p.exts[n - 1].0;
        assert!(is_grease(g_first), "first ext {g_first:#06x} is not GREASE");
        assert!(p.exts[0].1.is_empty());
        assert!(is_grease(g_last), "last ext {g_last:#06x} is not GREASE");
        assert_eq!(p.exts[n - 1].1, vec![0]);
        assert_ne!(g_first, g_last);

        let mid = &p.exts[1..n - 1];
        assert!(mid.iter().all(|(t, _)| !is_grease(*t)));

        let sv = p.ext(0x002b);
        assert_eq!(sv.len(), 7);
        assert_eq!(sv[0], 6);
        let g_ver = be16(&sv[1..3]);
        assert!(is_grease(g_ver));
        assert_eq!(&sv[3..], &[0x03, 0x04, 0x03, 0x03]);

        let sa = p.ext(0x000d);
        assert_eq!(sa.len(), 26);
        assert_eq!(be16(&sa[0..2]), 24);
        assert!(is_grease(be16(&sa[2..4])));
        let schemes = [
            0x0904u16, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806,
            0x0601,
        ];
        for (i, s) in schemes.iter().enumerate() {
            assert_eq!(be16(&sa[4 + i * 2..6 + i * 2]), *s);
        }

        let sg = p.ext(0x000a);
        assert_eq!(sg.len(), 12);
        assert_eq!(be16(&sg[0..2]), 10);
        let g_group = be16(&sg[2..4]);
        assert!(is_grease(g_group));
        assert_eq!(&sg[4..], &[0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]);

        let ks = p.ext(0x0033);
        assert_eq!(ks.len(), 1263);
        assert_eq!(be16(&ks[0..2]) as usize, ks.len() - 2);
        assert_eq!(be16(&ks[2..4]), g_group, "key_share GREASE must equal supported_groups GREASE");
        assert_eq!(be16(&ks[4..6]), 1);
        assert_eq!(ks[6], 0);
        assert_eq!(be16(&ks[7..9]), 0x11ec);
        assert_eq!(be16(&ks[9..11]), 1216);
        assert_eq!(be16(&ks[1227..1229]), 0x001d);
        assert_eq!(be16(&ks[1229..1231]), 32);

        assert!(p.ext(0x0017).is_empty());
        assert!(p.ext(0x0012).is_empty());
        assert!(p.ext(0x0023).is_empty());
        assert_eq!(p.ext(0x000b), [0x01, 0x00]);
        assert_eq!(p.ext(0x0005), [0x01, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(p.ext(0xff01), [0x00]);
        assert_eq!(p.ext(0x001b), [0x02, 0x00, 0x02]);
        assert_eq!(p.ext(0x002d), [0x01, 0x01]);
        assert_eq!(p.ext(EXT_ALPS), [0x00, 0x03, 0x02, b'h', b'2']);
        assert_eq!(p.ext(EXT_TRUST_ANCHORS), TRUST_ANCHORS);
        assert_eq!(
            p.ext(0x0010),
            [
                0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1'
            ]
        );

        let ech = p.ext(0xfe0d);
        assert!(ech.len() >= 42);
        assert_eq!(&ech[0..3], &[0x00, 0x00, 0x01]);
        assert_eq!(&ech[3..5], &[0x00, 0x01]);
        assert_eq!(&ech[6..8], &[0x00, 0x20]);
        let inner_len = be16(&ech[40..42]) as usize;
        assert_eq!(ech.len(), 42 + inner_len);
        assert!(
            [144usize, 176, 208, 240].contains(&inner_len),
            "unexpected ECH payload length {inner_len}"
        );
    }

    #[test]
    fn shaped_client_hello_matches_chrome_for_ip() {
        let p = capture_hello("127.0.0.1");
        assert_eq!(p.ciphers.len(), 16);
        assert!(is_grease(p.ciphers[0]));
        assert_eq!(
            &p.ciphers[1..],
            &[
                0x1301u16, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x009c, 0x009d, 0x002f, 0x0035
            ]
        );
        assert_eq!(p.exts.len(), 18);
        let mut mid: Vec<u16> = p.exts[1..17].iter().map(|(t, _)| *t).collect();
        mid.sort_unstable();
        let mut expected = REAL_EXTS.to_vec();
        expected.sort_unstable();
        assert_eq!(mid, expected);
        let ext_bytes: usize = p.exts.iter().map(|(_, v)| 4 + v.len()).sum();
        assert!(
            (1700..=2100).contains(&ext_bytes),
            "unexpected extension bytes {ext_bytes}"
        );
        check_chrome_body(&p);
    }

    #[test]
    fn shaped_client_hello_matches_chrome_with_sni() {
        let p = capture_hello("example.com");
        assert_eq!(p.exts.len(), 19);
        let mut mid: Vec<u16> = p.exts[1..18].iter().map(|(t, _)| *t).collect();
        mid.sort_unstable();
        let mut expected = REAL_EXTS.to_vec();
        expected.push(0x0000);
        expected.sort_unstable();
        assert_eq!(mid, expected);
        let sni = p.ext(0x0000);
        assert_eq!(be16(&sni[0..2]) as usize, sni.len() - 2);
        assert_eq!(sni[2], 0x00);
        assert_eq!(be16(&sni[3..5]) as usize, 11);
        assert_eq!(&sni[5..], b"example.com");
        check_chrome_body(&p);
    }

    #[test]
    fn shaped_client_hello_varies_between_connections() {
        let mut orders = std::collections::HashSet::new();
        let mut greases = std::collections::HashSet::new();
        for _ in 0..8 {
            let p = capture_hello("127.0.0.1");
            check_chrome_body(&p);
            let order: Vec<u16> = p.exts[1..p.exts.len() - 1].iter().map(|(t, _)| *t).collect();
            orders.insert(order);
            greases.insert((p.exts[0].0, p.exts[p.exts.len() - 1].0));
        }
        assert!(orders.len() > 1, "extension order never changed");
        assert!(greases.len() > 1, "GREASE values never changed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn chrome_stream_echo_roundtrip() {
        use tokio::net::TcpListener;
        let dir = std::env::temp_dir().join(format!("rustunnel-chrome-echo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (cert, key, fp) =
            crate::tls::load_or_generate_cert(&dir, Some("127.0.0.1".parse().unwrap())).unwrap();
        let scfg = crate::tls::server_config(cert, key).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(scfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = vec![0u8; 65536];
            loop {
                let n = match tls.read(&mut buf).await {
                    Ok(n) => n,
                    Err(_) => break,
                };
                if n == 0 {
                    break;
                }
                if tls.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let conn = ChromeConnector::new(&fp).unwrap();
        let name = crate::tls::server_name_for(&addr.to_string()).unwrap();
        let stream = conn.connect(name, tcp).await.unwrap();
        let payload: Vec<u8> = (0..1_000_000).map(|i| (i * 7 % 251) as u8).collect();
        let (mut rd, mut wr) = tokio::io::split(stream);
        let expect = payload.clone();
        let reader = tokio::spawn(async move {
            let mut got = vec![0u8; expect.len()];
            rd.read_exact(&mut got).await.unwrap();
            assert_eq!(got, expect);
        });
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            wr.write_all(&payload).await.unwrap();
            wr.flush().await.unwrap();
            reader.await.unwrap();
            drop(wr);
            let _ = server.await;
        })
        .await
        .expect("chrome stream echo timed out");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
