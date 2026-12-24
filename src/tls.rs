use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

#[cfg(not(feature = "chrome-fp"))]
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
#[cfg(not(feature = "chrome-fp"))]
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
#[cfg(not(feature = "chrome-fp"))]
use rustls::pki_types::UnixTime;
use rustls::ServerConfig;
#[cfg(not(feature = "chrome-fp"))]
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};

use crate::BoxError;

pub fn load_or_generate_cert(
    data_dir: &Path,
    ip: Option<IpAddr>,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>, String), BoxError> {
    let cert_path = data_dir.join("cert.der");
    let key_path = data_dir.join("key.der");
    if cert_path.exists() && key_path.exists() {
        let cert = CertificateDer::from(std::fs::read(&cert_path)?);
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(std::fs::read(&key_path)?));
        let fp = fingerprint(&cert);
        return Ok((cert, key, fp));
    }
    std::fs::create_dir_all(data_dir)?;
    let mut sans = vec!["localhost".to_string()];
    if let Some(ip) = ip {
        sans.push(ip.to_string());
    }
    let ck = rcgen::generate_simple_self_signed(sans).map_err(|e| format!("rcgen: {e}"))?;
    let cert = ck.cert.der().clone();
    let key_bytes = ck.signing_key.serialize_der();
    std::fs::write(&cert_path, cert.as_ref())?;
    std::fs::write(&key_path, &key_bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    let fp = fingerprint(&cert);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes));
    Ok((cert, key, fp))
}

pub fn fingerprint(cert: &CertificateDer<'_>) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, cert.as_ref());
    let mut out = String::with_capacity(64);
    for b in digest.as_ref() {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[allow(deprecated)]
pub fn server_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, BoxError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("tls versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| format!("tls cert: {e}"))?;
    Ok(Arc::new(cfg))
}

#[cfg(not(feature = "chrome-fp"))]
#[allow(deprecated)]
pub fn client_config(fingerprint_hex: &str) -> Result<Arc<ClientConfig>, BoxError> {
    let expected = parse_fingerprint(fingerprint_hex)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let algs = provider.signature_verification_algorithms.clone();
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("tls versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(FingerprintVerifier { expected, algs }))
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

pub fn server_name_for(server: &str) -> Result<ServerName<'static>, BoxError> {
    let host = match server.parse::<SocketAddr>() {
        Ok(sa) => sa.ip().to_string(),
        Err(_) => match server.rsplit_once(':') {
            Some((h, _)) if !h.contains(':') => h.to_string(),
            _ => server.to_string(),
        },
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_string()).map_err(|e| format!("bad server hostname: {e}").into())
}

pub fn parse_fingerprint(s: &str) -> Result<[u8; 32], BoxError> {
    let trimmed = s.trim();
    let trimmed = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    let hex: String = trimmed
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    if hex.len() != 64 {
        return Err("server_fingerprint must be 64 hex chars (sha256 of the server cert DER)".into());
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| "server_fingerprint contains non-hex characters")?;
    }
    Ok(out)
}

#[cfg(not(feature = "chrome-fp"))]
#[derive(Debug)]
struct FingerprintVerifier {
    expected: [u8; 32],
    algs: WebPkiSupportedAlgorithms,
}

#[cfg(not(feature = "chrome-fp"))]
impl ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let digest = ring::digest::digest(&ring::digest::SHA256, end_entity.as_ref());
        let mut diff = 0u8;
        for (a, b) in digest.as_ref().iter().zip(self.expected.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server certificate fingerprint mismatch".into(),
            ))
        }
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
