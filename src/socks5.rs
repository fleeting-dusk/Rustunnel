use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub enum Request {
    Connect { host: String, port: u16 },
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

pub async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
) -> io::Result<Request> {
    let mut hdr = [0u8; 2];
    s.read_exact(&mut hdr).await?;
    if hdr[0] != 5 {
        return Err(invalid("socks5: bad version"));
    }
    let nmethods = hdr[1] as usize;
    let mut methods = vec![0u8; nmethods];
    if nmethods > 0 {
        s.read_exact(&mut methods).await?;
    }
    if !methods.contains(&0) {
        let _ = s.write_all(&[5, 0xff]).await;
        let _ = s.flush().await;
        return Err(invalid("socks5: no acceptable auth method"));
    }
    s.write_all(&[5, 0]).await?;
    s.flush().await?;
    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    if req[0] != 5 {
        return Err(invalid("socks5: bad request version"));
    }
    if req[1] != 1 {
        let _ = send_reply(s, 0x07).await;
        return Err(invalid("socks5: unsupported command"));
    }
    let host = match req[3] {
        1 => {
            let mut ip = [0u8; 4];
            s.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        4 => {
            let mut ip = [0u8; 16];
            s.read_exact(&mut ip).await?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut d = vec![0u8; l[0] as usize];
            if !d.is_empty() {
                s.read_exact(&mut d).await?;
            }
            String::from_utf8(d).map_err(|_| invalid("socks5: bad domain"))?
        }
        _ => {
            let _ = send_reply(s, 0x08).await;
            return Err(invalid("socks5: bad address type"));
        }
    };
    let mut p = [0u8; 2];
    s.read_exact(&mut p).await?;
    let port = u16::from_be_bytes(p);
    Ok(Request::Connect { host, port })
}

pub async fn send_reply<S: AsyncWrite + Unpin>(s: &mut S, rep: u8) -> io::Result<()> {
    let resp = [5u8, rep, 0, 1, 0, 0, 0, 0, 0, 0];
    s.write_all(&resp).await?;
    s.flush().await
}
