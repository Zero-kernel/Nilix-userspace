//! Line-framed `AF_UNIX` control protocol between `nilix-init` and `nilixctl`.
//!
//! Request format: single line ending with `\n`:
//!   `PING`
//!   `LIST`
//!   `STATUS <service>`
//!   `START <service>`
//!   `STOP <service>`
//!   `RESTART <service>`
//!   `SHUTDOWN`
//!   `REBOOT`
//!
//! Response format:
//!   `OK <summary>\n`
//!   `<body line 1>\n`
//!   ...
//!   `END\n`
//! or:
//!   `ERR <message>\n`
//!   `END\n`

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::sys;

pub const DEFAULT_SOCKET_PATH: &str = "/run/nilix/init.sock";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlRequest {
    Ping,
    List,
    Status(String),
    Start(String),
    Stop(String),
    Restart(String),
    Shutdown,
    Reboot,
}

impl ControlRequest {
    pub fn to_wire(&self) -> String {
        match self {
            ControlRequest::Ping => "PING\n".to_string(),
            ControlRequest::List => "LIST\n".to_string(),
            ControlRequest::Status(s) => format!("STATUS {}\n", s),
            ControlRequest::Start(s) => format!("START {}\n", s),
            ControlRequest::Stop(s) => format!("STOP {}\n", s),
            ControlRequest::Restart(s) => format!("RESTART {}\n", s),
            ControlRequest::Shutdown => "SHUTDOWN\n".to_string(),
            ControlRequest::Reboot => "REBOOT\n".to_string(),
        }
    }

    pub fn parse_wire(line: &str) -> Result<Self, String> {
        let trimmed = line.trim();
        let mut parts = trimmed.split_whitespace();
        let cmd = parts.next().ok_or_else(|| "empty request".to_string())?;
        match cmd {
            "PING" => Ok(ControlRequest::Ping),
            "LIST" => Ok(ControlRequest::List),
            "STATUS" => Ok(ControlRequest::Status(
                parts
                    .next()
                    .ok_or_else(|| "STATUS requires service name".to_string())?
                    .to_string(),
            )),
            "START" => Ok(ControlRequest::Start(
                parts
                    .next()
                    .ok_or_else(|| "START requires service name".to_string())?
                    .to_string(),
            )),
            "STOP" => Ok(ControlRequest::Stop(
                parts
                    .next()
                    .ok_or_else(|| "STOP requires service name".to_string())?
                    .to_string(),
            )),
            "RESTART" => Ok(ControlRequest::Restart(
                parts
                    .next()
                    .ok_or_else(|| "RESTART requires service name".to_string())?
                    .to_string(),
            )),
            "SHUTDOWN" => Ok(ControlRequest::Shutdown),
            "REBOOT" => Ok(ControlRequest::Reboot),
            _ => Err(format!("unknown command '{}'", cmd)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlResponse {
    pub ok: bool,
    pub summary: String,
    pub lines: Vec<String>,
}

impl ControlResponse {
    pub fn ok(summary: impl Into<String>, lines: Vec<String>) -> Self {
        Self {
            ok: true,
            summary: summary.into(),
            lines,
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            summary: msg.into(),
            lines: Vec::new(),
        }
    }

    pub fn write_to<W: Write>(&self, w: &mut W) -> io::Result<()> {
        if self.ok {
            writeln!(w, "OK {}", self.summary)?;
        } else {
            writeln!(w, "ERR {}", self.summary)?;
        }
        for line in &self.lines {
            writeln!(w, "{}", line)?;
        }
        writeln!(w, "END")?;
        w.flush()
    }

    pub fn read_from<R: BufRead>(r: &mut R) -> io::Result<Self> {
        let mut header = String::new();
        let n = r.read_line(&mut header)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "control socket closed before response header",
            ));
        }
        if !header.ends_with('\n') {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "control socket closed mid-response header",
            ));
        }
        let header = header.trim_end_matches(['\r', '\n']);
        let (ok, summary) = if let Some(rest) = header.strip_prefix("OK") {
            if !rest.is_empty() && !rest.starts_with(' ') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("malformed response header: {}", header),
                ));
            }
            (true, rest.trim().to_string())
        } else if let Some(rest) = header.strip_prefix("ERR") {
            if !rest.is_empty() && !rest.starts_with(' ') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("malformed response header: {}", header),
                ));
            }
            (false, rest.trim().to_string())
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("malformed response header: {}", header),
            ));
        };

        let mut lines = Vec::new();
        loop {
            let mut line = String::new();
            let read = r.read_line(&mut line)?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "control socket closed before END delimiter",
                ));
            }
            if !line.ends_with('\n') {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "control socket closed mid-response line",
                ));
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed == "END" {
                break;
            }
            lines.push(trimmed.to_string());
        }
        Ok(Self { ok, summary, lines })
    }
}

pub fn send_control_request(
    socket_path: &Path,
    req: &ControlRequest,
) -> io::Result<ControlResponse> {
    let stream = UnixStream::connect(socket_path)?;
    sys::send_all_nosignal(stream.as_raw_fd(), req.to_wire().as_bytes())?;
    let mut reader = BufReader::new(stream);
    ControlResponse::read_from(&mut reader)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_protocol_roundtrip() {
        for req in [
            ControlRequest::Ping,
            ControlRequest::List,
            ControlRequest::Status("network".into()),
            ControlRequest::Start("demo".into()),
            ControlRequest::Stop("demo".into()),
            ControlRequest::Restart("demo".into()),
            ControlRequest::Shutdown,
            ControlRequest::Reboot,
        ] {
            let wire = req.to_wire();
            assert_eq!(ControlRequest::parse_wire(&wire).unwrap(), req);
        }

        let resp = ControlResponse::ok("2 services", vec!["network\texited\t0".into()]);
        let mut buf = Vec::new();
        resp.write_to(&mut buf).unwrap();
        let parsed = ControlResponse::read_from(&mut Cursor::new(buf)).unwrap();
        assert_eq!(parsed, resp);

        // Truncated responses missing newline or END delimiter must fail.
        for truncated in [
            b"OK partial".as_slice(),
            b"OK partial\nline1\n".as_slice(),
            b"OK partial\nEND".as_slice(),
        ] {
            let err = ControlResponse::read_from(&mut Cursor::new(truncated))
                .expect_err("truncated response must fail");
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        }
    }
}
