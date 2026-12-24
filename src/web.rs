pub enum Parse<T> {
    Complete(T),
    Incomplete,
    Invalid,
}

pub fn normalize_domain(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn is_tls_prefix(data: &[u8]) -> bool {
    data.len() >= 3 && data[0] == 0x16 && data[1] == 0x03
}

pub fn parse_sni(data: &[u8]) -> Parse<Option<String>> {
    if data.len() < 5 {
        return Parse::Incomplete;
    }
    if data[0] != 0x16 || data[1] != 0x03 {
        return Parse::Invalid;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let total = 5 + rec_len;
    if data.len() < total {
        return Parse::Incomplete;
    }
    match parse_client_hello(&data[5..total]) {
        Some(sni) => Parse::Complete(sni),
        None => Parse::Invalid,
    }
}

fn parse_client_hello(hs: &[u8]) -> Option<Option<String>> {
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
    if hs.len() < 4 + hs_len {
        return None;
    }
    let body = &hs[4..4 + hs_len];
    if body.len() < 34 {
        return None;
    }
    let mut p = 2 + 32;
    let sid = *body.get(p)? as usize;
    p += 1;
    if p + sid > body.len() {
        return None;
    }
    p += sid;
    if p + 2 > body.len() {
        return None;
    }
    let cs = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2;
    if p + cs > body.len() {
        return None;
    }
    p += cs;
    let cm = *body.get(p)? as usize;
    p += 1;
    if p + cm > body.len() {
        return None;
    }
    p += cm;
    if p == body.len() {
        return Some(None);
    }
    if p + 2 > body.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2;
    let end = (p + ext_total).min(body.len());
    while p + 4 <= end {
        let et = u16::from_be_bytes([body[p], body[p + 1]]);
        let el = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
        p += 4;
        if p + el > end {
            return None;
        }
        if et == 0 {
            let ext = &body[p..p + el];
            if ext.len() < 2 {
                return Some(None);
            }
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            let mut q = 2;
            let list_end = (2 + list_len).min(ext.len());
            while q + 3 <= list_end {
                let nt = ext[q];
                let nl = u16::from_be_bytes([ext[q + 1], ext[q + 2]]) as usize;
                q += 3;
                if q + nl > list_end {
                    break;
                }
                if nt == 0 {
                    let host = std::str::from_utf8(&ext[q..q + nl]).ok()?;
                    let host = normalize_domain(host);
                    if host.is_empty() {
                        return Some(None);
                    }
                    return Some(Some(host));
                }
                q += nl;
            }
            return Some(None);
        }
        p += el;
    }
    Some(None)
}

pub fn parse_host(data: &[u8]) -> Parse<Option<String>> {
    let head_end = data.windows(4).position(|w| w == b"\r\n\r\n");
    let Some(pos) = head_end else {
        if data.len() >= 16 * 1024 {
            return Parse::Invalid;
        }
        return Parse::Incomplete;
    };
    let head = String::from_utf8_lossy(&data[..pos]);
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    if first.split(' ').count() < 3 {
        return Parse::Invalid;
    }
    let mut host = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                host = parse_host_value(v);
                break;
            }
        }
    }
    Parse::Complete(host)
}

fn parse_host_value(v: &str) -> Option<String> {
    let v = v.trim();
    if v.is_empty() {
        return None;
    }
    let host = if let Some(rest) = v.strip_prefix('[') {
        match rest.find(']') {
            Some(i) => &rest[..i],
            None => return None,
        }
    } else {
        match v.split_once(':') {
            Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) => h,
            _ => v,
        }
    };
    let h = normalize_domain(host);
    if h.is_empty() { None } else { Some(h) }
}
