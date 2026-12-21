use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::io::FromRawFd;
use std::os::unix::net::UnixListener;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::thread;

use nilix_ipc::sys;

fn broken_pipe_stdio() -> Stdio {
    let (r, w) = sys::create_pipe_cloexec().expect("create_pipe_cloexec");
    // Close the read end immediately so the first write to `w` hits EPIPE/SIGPIPE.
    sys::close_raw(r);
    let write_file = unsafe { File::from_raw_fd(w) };
    Stdio::from(write_file)
}

#[test]
fn nilixctl_ps_broken_pipe_exits_with_sigpipe_not_panic() {
    let output = Command::new(env!("CARGO_BIN_EXE_nilixctl"))
        .arg("ps")
        .stdout(broken_pipe_stdio())
        .stderr(Stdio::piped())
        .output()
        .expect("run nilixctl ps");

    assert_eq!(
        output.status.signal(),
        Some(sys::SIGPIPE),
        "expected SIGPIPE (13), got status={:?}, stderr={:?}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "expected empty stderr (no Rust panic), got: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn nilixctl_ps_early_reader_close_never_panics() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nilixctl"))
        .arg("ps")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nilixctl ps");

    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);
    let mut first_line = String::new();
    let n = reader.read_line(&mut first_line).expect("read header line");
    assert!(n > 0, "expected header line from nilixctl ps");
    // Close the read end immediately after the first line (equivalent to `| head -1`).
    drop(reader);

    let mut stderr_buf = String::new();
    child
        .stderr
        .take()
        .expect("piped stderr")
        .read_to_string(&mut stderr_buf)
        .expect("read stderr");
    let status = child.wait().expect("wait nilixctl ps");

    // On small PID namespaces the entire `ps` output can fit into the 64 KiB
    // pipe buffer and exit 0 before `drop(reader)`; on larger hosts it is
    // terminated by SIGPIPE (13). Either way it must never panic / SIGABRT.
    assert!(
        status.signal() == Some(sys::SIGPIPE) || status.code() == Some(0),
        "expected SIGPIPE (13) or clean exit 0, got status={:?}, stderr={:?}",
        status,
        stderr_buf
    );
    assert!(
        stderr_buf.is_empty(),
        "expected empty stderr (no Rust panic), got: {:?}",
        stderr_buf
    );
}

#[test]
fn nilixctl_help_closed_pipe_exits_with_sigpipe_not_panic() {
    let output = Command::new(env!("CARGO_BIN_EXE_nilixctl"))
        .arg("--help")
        .stdout(broken_pipe_stdio())
        .stderr(Stdio::piped())
        .output()
        .expect("run nilixctl --help");

    assert_eq!(
        output.status.signal(),
        Some(sys::SIGPIPE),
        "expected SIGPIPE (13), got status={:?}, stderr={:?}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "expected empty stderr, got: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn nilixctl_control_socket_peer_close_returns_error_not_sigpipe() {
    let sock_path = std::env::temp_dir().join(format!(
        "nilixctl-sigpipe-sock-test-{}.sock",
        std::process::id()
    ));
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).expect("bind UnixListener");

    let srv = thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            // Immediately close connection without reading or replying.
            drop(stream);
        }
    });

    let output = Command::new(env!("CARGO_BIN_EXE_nilixctl"))
        .arg("--socket")
        .arg(&sock_path)
        .arg("ping")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run nilixctl ping");

    let _ = srv.join();
    let _ = fs::remove_file(&sock_path);

    assert_eq!(
        output.status.code(),
        Some(1),
        "expected exit code 1 (not SIGPIPE death), got status={:?}, stderr={:?}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.signal().is_none(),
        "must not die from signal on control socket peer close"
    );
}
