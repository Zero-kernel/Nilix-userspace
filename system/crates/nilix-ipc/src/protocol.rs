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
//! Service verbs normally take the trimmed remainder of the line. To preserve
//! outer whitespace, suffix the verb with a colon (e.g. `START: <service>`).
//! After one separator character the rest is literal, including any spaces.
//! The marker belongs to the verb so names starting with a colon stay unambiguous.
//! Older receivers reject these suffixed verbs as unknown commands.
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
use crate::unit::validate_service_name;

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

fn service_wire(verb: &str, name: &str) -> String {
    let separator = if name.trim() == name { " " } else { ": " };
    format!("{verb}{separator}{name}\n")
}

impl ControlRequest {
    /// Encode a request with a valid service name. The socket client also checks
    /// names supplied by callers before sending a frame.
    pub fn to_wire(&self) -> String {
        match self {
            ControlRequest::Ping => "PING\n".to_string(),
            ControlRequest::List => "LIST\n".to_string(),
            ControlRequest::Status(s) => service_wire("STATUS", s),
            ControlRequest::Start(s) => service_wire("START", s),
            ControlRequest::Stop(s) => service_wire("STOP", s),
            ControlRequest::Restart(s) => service_wire("RESTART", s),
            ControlRequest::Shutdown => "SHUTDOWN\n".to_string(),
            ControlRequest::Reboot => "REBOOT\n".to_string(),
        }
    }

    fn checked_wire(&self) -> io::Result<String> {
        if let Self::Status(s) | Self::Start(s) | Self::Stop(s) | Self::Restart(s) = self {
            validate_service_name(s)
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
        }
        Ok(self.to_wire())
    }

    pub fn parse_wire(line: &str) -> Result<Self, String> {
        let line = line
            .strip_suffix("\r\n")
            .or_else(|| line.strip_suffix('\n'))
            .unwrap_or(line);
        if line.contains(['\r', '\n']) {
            return Err("expected a single request line".to_string());
        }
        let line = line.trim_start();
        let (cmd, args) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        let service = || {
            let name = if cmd.ends_with(':') {
                args
            } else {
                args.trim()
            };
            if name.is_empty() {
                return Err(format!("{} requires service name", cmd));
            }
            Ok(name.to_string())
        };
        match cmd {
            "" => Err("empty request".to_string()),
            "PING" => Ok(ControlRequest::Ping),
            "LIST" => Ok(ControlRequest::List),
            "STATUS" | "STATUS:" => service().map(ControlRequest::Status),
            "START" | "START:" => service().map(ControlRequest::Start),
            "STOP" | "STOP:" => service().map(ControlRequest::Stop),
            "RESTART" | "RESTART:" => service().map(ControlRequest::Restart),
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
    let wire = req.checked_wire()?;
    let stream = UnixStream::connect(socket_path)?;
    sys::send_all_nosignal(stream.as_raw_fd(), wire.as_bytes())?;
    let mut reader = BufReader::new(stream);
    ControlResponse::read_from(&mut reader)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn service_requests(name: &str) -> [(&'static str, ControlRequest); 4] {
        [
            ("STATUS", ControlRequest::Status(name.into())),
            ("START", ControlRequest::Start(name.into())),
            ("STOP", ControlRequest::Stop(name.into())),
            ("RESTART", ControlRequest::Restart(name.into())),
        ]
    }

    #[test]
    fn service_requests_preserve_the_complete_unit_name() {
        for name in [
            "web server",
            "web-server",
            ":web",
            "STATUS: web",
            "web  server\tworker",
            "web\u{2003}server",
        ] {
            let config = format!("name = {name}\nexec = /bin/demo");
            let unit = crate::unit::ServiceUnit::parse(&config, "fallback").unwrap();
            assert_eq!(unit.name, name);
            for (verb, request) in service_requests(&unit.name) {
                let wire = request.checked_wire().unwrap();
                assert_eq!(wire, format!("{verb} {name}\n"));
                assert_eq!(ControlRequest::parse_wire(&wire).unwrap(), request);
                let padded = format!(" {verb}\t  {name}  \r\n");
                assert_eq!(ControlRequest::parse_wire(&padded).unwrap(), request);
            }
        }
    }

    #[test]
    fn service_requests_preserve_outer_whitespace_in_literal_names() {
        for name in ["api worker ", " api worker", "\t:web\u{2003}", "  "] {
            for (verb, request) in service_requests(name) {
                let wire = request.checked_wire().unwrap();
                assert_eq!(wire, format!("{verb}: {name}\n"));
                assert_eq!(ControlRequest::parse_wire(&wire).unwrap(), request);
                let crlf = format!("{verb}: {name}\r\n");
                assert_eq!(ControlRequest::parse_wire(&crlf).unwrap(), request);
            }
        }
    }

    #[test]
    fn service_requests_reject_missing_names_and_multiple_lines() {
        for verb in ["STATUS", "START", "STOP", "RESTART"] {
            for suffix in ["", "\n", "  \t\r\n"] {
                assert_eq!(
                    ControlRequest::parse_wire(&format!("{verb}{suffix}")),
                    Err(format!("{verb} requires service name")),
                );
            }
            for suffix in [":", ": \n", ": \r\n"] {
                assert!(ControlRequest::parse_wire(&format!("{verb}{suffix}")).is_err());
            }
            for suffix in [" web\nserver\n", " web\rserver\n", " web\n\n"] {
                assert!(ControlRequest::parse_wire(&format!("{verb}{suffix}")).is_err());
                assert!(ControlRequest::parse_wire(&format!("{verb}:{suffix}")).is_err());
            }
        }
    }

    #[test]
    fn service_requests_reject_unrepresentable_names_before_send() {
        for name in ["", "web\r", "web\nserver", " web\nserver "] {
            for (_, request) in service_requests(name) {
                let err = request.checked_wire().unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            }
        }
    }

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
