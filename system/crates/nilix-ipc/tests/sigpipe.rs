use std::io::{self, Write};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;

use nilix_ipc::sys;

/// Dedicated single-test binary so mutating process-wide `SIGPIPE` never races
/// with parallel unit tests in `nilix-ipc`.
#[test]
fn sigpipe_reset_nosignal_and_nested_ignore_guard() {
    // 1. Reset SIGPIPE to SIG_DFL and verify send_all_nosignal returns
    //    BrokenPipe without killing this process.
    sys::reset_sigpipe().expect("reset_sigpipe");
    let (a, b) = UnixStream::pair().expect("UnixStream::pair");
    drop(b);
    let err = sys::send_all_nosignal(a.as_raw_fd(), b"PING\n")
        .expect_err("send_all_nosignal to closed peer must fail");
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

    // 2. Verify nested out-of-order SigpipeIgnoreGuard drops keep SIGPIPE
    //    ignored until the last guard drops, then restore SIG_DFL.
    let (r, w) = sys::create_pipe_cloexec().expect("create_pipe_cloexec");
    sys::close_raw(r);
    let mut broken_pipe = unsafe { std::fs::File::from_raw_fd(w) };

    let g1 = sys::SigpipeIgnoreGuard::enter();
    let g2 = sys::SigpipeIgnoreGuard::enter();

    // Drop the outer guard FIRST (out of LIFO order): SIGPIPE must stay SIG_IGN
    // while g2 is still alive, so writing to a broken pipe returns BrokenPipe
    // instead of terminating the test process.
    drop(g1);
    let pipe_err = broken_pipe
        .write_all(b"still-ignored")
        .expect_err("broken pipe write while g2 active must return EPIPE");
    assert_eq!(pipe_err.kind(), io::ErrorKind::BrokenPipe);

    // Drop the final guard: SIGPIPE is restored to SIG_DFL.
    drop(g2);

    // Confirm SIG_DFL was restored by checking that send_all_nosignal still
    // succeeds safely via MSG_NOSIGNAL and spawning a child inheriting SIG_DFL
    // dies on SIGPIPE when writing to a broken pipe.
    let (a2, b2) = UnixStream::pair().expect("UnixStream::pair");
    drop(b2);
    let err2 = sys::send_all_nosignal(a2.as_raw_fd(), b"PING\n")
        .expect_err("send_all_nosignal must still return BrokenPipe");
    assert_eq!(err2.kind(), io::ErrorKind::BrokenPipe);

    // Verify via a forked child that SIGPIPE disposition is genuinely SIG_DFL
    // (the child writes to `broken_pipe` and MUST be killed by SIGPIPE).
    // Safe to fork here because this integration test binary has a single test
    // and no background threads.
    match unsafe { sys::fork_process() }.expect("fork_process") {
        0 => {
            let _ = broken_pipe.write_all(b"must-die-sigpipe");
            sys::exit_now(0);
        }
        child_pid => {
            let (_, outcome) = sys::waitpid_blocking(child_pid).expect("waitpid_blocking");
            assert_eq!(
                outcome,
                sys::WaitOutcome::Signaled(sys::SIGPIPE),
                "expected child to inherit restored SIG_DFL after last SigpipeIgnoreGuard dropped"
            );
        }
    }
}
