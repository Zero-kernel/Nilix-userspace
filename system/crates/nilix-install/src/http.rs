//! Minimal pure-Rust streaming HTTP/1.1 GET/HEAD client for Nilix Netinst.
//!
//! Supports IPv4/hostname mirrors, `Content-Length`, `Transfer-Encoding: chunked`,
//! bounded header reads, CRLF injection validation, and safe redirects with zero
//! external crates.

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

const MAX_REDIRECTS: usize = 5;
const MAX_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADERS: usize = 128;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const IO_TIMEOUT: Duration = Duration::from_secs(60);

fn ensure_firewall_allows_port(port: u16) {
    // Each `/proc/net/firewall` rule must be delivered in a single atomic `write(2)`
    // syscall (avoid `writeln!`, which splits formatted arguments across writes).
    let _ = fs::write("/proc/net/firewall", "allow udp dport 53\n");
    let _ = fs::write("/proc/net/firewall", "allow tcp dport 53\n");
    let _ = fs::write("/proc/net/firewall", format!("allow tcp dport {}\n", port));
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    host: String,
    port: u16,
    path: String,
}

fn is_valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn parse_http_url(raw_url: &str) -> io::Result<ParsedUrl> {
    // Strip URL fragment and reject ASCII control chars / whitespace (CRLF injection guard).
    let url = raw_url.split('#').next().unwrap_or(raw_url);
    if url.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mirror URL contains forbidden control characters or whitespace",
        ));
    }
    if url.starts_with("https://") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "HTTPS mirror '{}' requires a local HTTP mirror or proxy in Live Netinst (pass nilix.mirror=http://<host>:<port> or use an Offline Full Installer ISO)",
                url
            ),
        ));
    }
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported mirror URL '{}' (expected http://...)", url),
        )
    })?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid authority in URL '{}'", url),
        ));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p_str)) if !h.is_empty() => {
            let p = p_str.parse::<u16>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid port '{}' in URL '{}'", p_str, url),
                )
            })?;
            if p == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "port 0 is not valid in HTTP URL",
                ));
            }
            (h.to_string(), p)
        }
        _ => (authority.to_string(), 80u16),
    };
    if !is_valid_host(&host) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid host '{}' in URL", host),
        ));
    }
    Ok(ParsedUrl { host, port, path })
}

fn resolve_redirect(base: &ParsedUrl, loc: &str) -> String {
    if loc.starts_with("http://") || loc.starts_with("https://") {
        loc.to_string()
    } else if loc.starts_with("//") {
        format!("http:{}", loc)
    } else if loc.starts_with('/') {
        format!("http://{}:{}{}", base.host, base.port, loc)
    } else {
        let dir = match base.path.rfind('/') {
            Some(idx) => &base.path[..=idx],
            None => "/",
        };
        format!("http://{}:{}{}{}", base.host, base.port, dir, loc)
    }
}

fn is_loopback_host_or_addr(host: &str, addr: &SocketAddr) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || match addr.ip() {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => v6.is_loopback(),
        }
}

fn read_line_limited<R: BufRead>(reader: &mut R, max_len: usize) -> io::Result<Option<String>> {
    let mut bytes = Vec::new();
    loop {
        let avail = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if avail.is_empty() {
            if bytes.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated HTTP line before newline",
            ));
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if bytes.len() + take > max_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP line exceeds maximum length",
                ));
            }
            bytes.extend_from_slice(&avail[..take]);
            reader.consume(take);
            break;
        }
        let take = avail.len();
        if bytes.len() + take > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP line exceeds maximum length",
            ));
        }
        bytes.extend_from_slice(avail);
        reader.consume(take);
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP header line"))
}

enum BodyMode {
    ContentLength(u64),
    Chunked { chunk_rem: u64, done: bool },
    UntilEof,
}

pub struct HttpBodyReader {
    reader: BufReader<TcpStream>,
    mode: BodyMode,
    pub content_length: Option<u64>,
}

impl Read for HttpBodyReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match &mut self.mode {
            BodyMode::ContentLength(rem) => {
                if *rem == 0 {
                    return Ok(0);
                }
                let want = (*rem as usize).min(buf.len());
                let n = loop {
                    match self.reader.read(&mut buf[..want]) {
                        Ok(n) => break n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                };
                if n == 0 && *rem > 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "HTTP response truncated before Content-Length",
                    ));
                }
                *rem -= n as u64;
                Ok(n)
            }
            BodyMode::Chunked { chunk_rem, done } => {
                if *done {
                    return Ok(0);
                }
                if *chunk_rem == 0 {
                    let Some(line) = read_line_limited(&mut self.reader, MAX_LINE_BYTES)? else {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated HTTP chunk header",
                        ));
                    };
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected empty HTTP chunk size line",
                        ));
                    }
                    let hex_part = trimmed.split(';').next().unwrap_or(trimmed).trim();
                    let sz = u64::from_str_radix(hex_part, 16).map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid HTTP chunk size '{}'", hex_part),
                        )
                    })?;
                    if sz == 0 {
                        // Consume bounded trailing header lines until blank terminator line.
                        for _ in 0..=MAX_HEADERS {
                            let Some(tline) = read_line_limited(&mut self.reader, MAX_LINE_BYTES)?
                            else {
                                break;
                            };
                            if tline == "\r\n" || tline == "\n" {
                                break;
                            }
                        }
                        *done = true;
                        return Ok(0);
                    }
                    *chunk_rem = sz;
                }
                let want = (*chunk_rem as usize).min(buf.len());
                let n = loop {
                    match self.reader.read(&mut buf[..want]) {
                        Ok(n) => break n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                };
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated HTTP chunk body",
                    ));
                }
                *chunk_rem -= n as u64;
                if *chunk_rem == 0 {
                    // Validate chunk terminator (`\r\n` or `\n`) without consuming next chunk bytes.
                    let Some(term) = read_line_limited(&mut self.reader, 4)? else {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated HTTP chunk terminator",
                        ));
                    };
                    if term != "\r\n" && term != "\n" {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "malformed HTTP chunk terminator",
                        ));
                    }
                }
                Ok(n)
            }
            BodyMode::UntilEof => loop {
                match self.reader.read(buf) {
                    Ok(n) => return Ok(n),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            },
        }
    }
}

/// Perform a streaming HTTP/1.1 GET request and return a body reader.
pub fn http_get_stream(url: &str) -> io::Result<HttpBodyReader> {
    http_request_stream(url, "GET")
}

/// Preflight an HTTP URL with `HEAD` (following redirects) to confirm reachability
/// before modifying target disk partitions.
pub fn http_head_ok(url: &str) -> io::Result<Option<u64>> {
    let body = http_request_stream(url, "HEAD")?;
    Ok(body.content_length)
}

fn connect_any(host: &str, port: u16, allow_loopback: bool) -> io::Result<TcpStream> {
    let addr_str = format!("{}:{}", host, port);
    let mut addrs: Vec<SocketAddr> = addr_str.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("failed to resolve host '{}'", host),
        ));
    }
    // Prefer IPv4 addresses first (Nilix default SLIRP stack is IPv4).
    addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });

    let mut last_err: Option<io::Error> = None;
    for addr in addrs {
        if !allow_loopback && is_loopback_host_or_addr(host, &addr) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing redirect to loopback address {}", addr),
            ));
        }
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("failed to connect to HTTP mirror")))
}

fn http_request_stream(url: &str, method: &str) -> io::Result<HttpBodyReader> {
    let initial_parsed = parse_http_url(url)?;
    let initial_port = initial_parsed.port;
    let initial_is_loopback = initial_parsed.host.eq_ignore_ascii_case("localhost")
        || initial_parsed
            .host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    // Only open firewall for the user-configured initial mirror port (never for
    // arbitrary ports supplied by untrusted HTTP redirects).
    ensure_firewall_allows_port(initial_port);

    let mut current_url = url.to_string();
    for hop in 0..=MAX_REDIRECTS {
        let parsed = parse_http_url(&current_url)?;
        if hop > 0 && parsed.port != initial_port && parsed.port != 80 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing HTTP redirect to non-standard port {} (configured port {})",
                    parsed.port, initial_port
                ),
            ));
        }
        if parsed.port == 80 {
            ensure_firewall_allows_port(80);
        }

        let mut stream = connect_any(&parsed.host, parsed.port, hop == 0 || initial_is_loopback)?;
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

        let host_hdr = if parsed.port == 80 {
            parsed.host.clone()
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };
        let req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: nilix-install/1.3\r\nConnection: close\r\n\r\n",
            method, parsed.path, host_hdr
        );
        stream.write_all(req.as_bytes())?;
        stream.flush()?;

        let mut reader = BufReader::with_capacity(32_768, stream);
        let Some(status_line) = read_line_limited(&mut reader, MAX_LINE_BYTES)? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty HTTP response",
            ));
        };
        let status_code: u16 = status_line
            .split_ascii_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("malformed HTTP status line '{}'", status_line.trim()),
                )
            })?;

        let mut content_length: Option<u64> = None;
        let mut chunked = false;
        let mut location: Option<String> = None;

        let mut header_count = 0usize;
        loop {
            let Some(line) = read_line_limited(&mut reader, MAX_LINE_BYTES)? else {
                break;
            };
            if line == "\r\n" || line == "\n" {
                break;
            }
            header_count += 1;
            if header_count > MAX_HEADERS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP response exceeded maximum header count",
                ));
            }
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let val = v.trim();
                match kl.as_str() {
                    "content-length" => {
                        content_length = val.parse::<u64>().ok();
                    }
                    "transfer-encoding" => {
                        if val.to_ascii_lowercase().contains("chunked") {
                            chunked = true;
                        }
                    }
                    "location" => {
                        location = Some(val.to_string());
                    }
                    _ => {}
                }
            }
        }

        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            let Some(loc) = location else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("HTTP {} redirect missing Location header", status_code),
                ));
            };
            current_url = resolve_redirect(&parsed, &loc);
            continue;
        }

        if status_code != 200 {
            return Err(io::Error::other(format!(
                "HTTP {} fetching {}",
                status_code, current_url
            )));
        }

        let mode = if chunked {
            BodyMode::Chunked {
                chunk_rem: 0,
                done: false,
            }
        } else if let Some(cl) = content_length {
            BodyMode::ContentLength(cl)
        } else {
            BodyMode::UntilEof
        };
        return Ok(HttpBodyReader {
            reader,
            mode,
            content_length,
        });
    }
    Err(io::Error::other("too many HTTP redirects"))
}

/// Fetch a small UTF-8 text resource (e.g., `SHA256SUMS.txt`, bounded to 1 MiB).
pub fn http_get_text(url: &str, max_bytes: usize) -> io::Result<String> {
    let mut body = http_get_stream(url)?;
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = body.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if data.len() + n > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "HTTP text response from {} exceeds {} bytes",
                    url, max_bytes
                ),
            ));
        }
        data.extend_from_slice(&buf[..n]);
    }
    String::from_utf8(data).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("non-UTF-8 text response from {}", url),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_url_rejects_crlf_and_port_zero() {
        assert!(parse_http_url("http://10.0.2.2:8080/a\r\nX-Inject: 1").is_err());
        assert!(parse_http_url("http://10.0.2.2:0/a").is_err());
        assert!(parse_http_url("http://10.0.2.2:8080/a b").is_err());
        let p = parse_http_url("http://10.0.2.2:8080/dir/file.tar.gz#frag").unwrap();
        assert_eq!(p.host, "10.0.2.2");
        assert_eq!(p.port, 8080);
        assert_eq!(p.path, "/dir/file.tar.gz");
        assert_eq!(
            resolve_redirect(&p, "//cdn.example.org/x.tar.gz"),
            "http://cdn.example.org/x.tar.gz"
        );
        assert_eq!(
            resolve_redirect(&p, "other.tar.gz"),
            "http://10.0.2.2:8080/dir/other.tar.gz"
        );
    }
}
