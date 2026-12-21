//! Thin, safe Rust wrappers over Linux x86_64 C library / kernel ABI calls.
//!
//! Targets both `x86_64-unknown-linux-musl` (static or dynamic `ld-musl`) and
//! host `x86_64-unknown-linux-gnu` for unit testing.

use std::ffi::{CString, OsStr};
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::RawFd;
use std::path::Path;
use std::sync::Mutex;

// Mount flags (Linux ABI)
pub const MS_RDONLY: u64 = 1;
pub const MS_NOSUID: u64 = 2;
pub const MS_NODEV: u64 = 4;
pub const MS_NOEXEC: u64 = 8;
pub const MS_REMOUNT: u64 = 32;
pub const MS_BIND: u64 = 4096;
pub const MS_REC: u64 = 16384;
pub const MS_PRIVATE: u64 = 1 << 18;
pub const MNT_DETACH: i32 = 2;

// Signals (Linux x86_64)
pub const SIGHUP: i32 = 1;
pub const SIGINT: i32 = 2;
pub const SIGQUIT: i32 = 3;
pub const SIGKILL: i32 = 9;
pub const SIGUSR1: i32 = 10;
pub const SIGUSR2: i32 = 12;
pub const SIGPIPE: i32 = 13;
pub const SIGTERM: i32 = 15;
pub const SIGCHLD: i32 = 17;
pub const SIGCONT: i32 = 18;
pub const SIGSTOP: i32 = 19;
pub const SIGTSTP: i32 = 20;

// Waitpid options
pub const WNOHANG: i32 = 1;
pub const WUNTRACED: i32 = 2;

// Reboot commands
pub const LINUX_REBOOT_CMD_RESTART: i32 = 0x0123_4567;
pub const LINUX_REBOOT_CMD_HALT: i32 = 0xcdef_0123u32 as i32;
pub const LINUX_REBOOT_CMD_POWER_OFF: i32 = 0x4321_fedc;

// Clone / unshare namespace flags
pub const CLONE_NEWNS: i32 = 0x0002_0000;
pub const CLONE_NEWCGROUP: i32 = 0x0200_0000;
pub const CLONE_NEWUTS: i32 = 0x0400_0000;
pub const CLONE_NEWIPC: i32 = 0x0800_0000;
pub const CLONE_NEWUSER: i32 = 0x1000_0000;
pub const CLONE_NEWPID: i32 = 0x2000_0000;
pub const CLONE_NEWNET: i32 = 0x4000_0000;

// Network socket / ioctl constants (Linux x86_64)
const AF_INET: i32 = 2;
const SOCK_DGRAM: i32 = 2;
const SOCK_CLOEXEC: i32 = 0x80000;
const SIOCADDRT: u64 = 0x890b;
const SIOCGIFFLAGS: u64 = 0x8913;
const SIOCSIFFLAGS: u64 = 0x8914;
const SIOCGIFADDR: u64 = 0x8915;
const SIOCSIFADDR: u64 = 0x8916;
const SIOCGIFNETMASK: u64 = 0x891b;
const SIOCSIFNETMASK: u64 = 0x891c;
const SIOCGIFMTU: u64 = 0x8921;
const IFF_UP: i16 = 0x1;
const IFF_RUNNING: i16 = 0x40;
const RTF_UP: u16 = 0x0001;
const RTF_GATEWAY: u16 = 0x0002;

// Open / fcntl / flock constants
pub const O_RDONLY: i32 = 0;
pub const O_WRONLY: i32 = 1;
pub const O_RDWR: i32 = 2;
pub const O_CREAT: i32 = 0x40;
pub const O_TRUNC: i32 = 0x200;
pub const O_APPEND: i32 = 0x400;
pub const O_NONBLOCK: i32 = 0x800;
pub const LOCK_EX: i32 = 2;
pub const LOCK_NB: i32 = 4;
pub const LOCK_UN: i32 = 8;
const F_SETFD: i32 = 2;
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const F_DUPFD_CLOEXEC: i32 = 1030;
const FD_CLOEXEC: i32 = 1;

// Socket send flags (Linux x86_64)
const MSG_NOSIGNAL: i32 = 0x4000;

// Raw syscall numbers (x86_64)
const SYS_PIVOT_ROOT: i64 = 155;
const SYS_PIDFD_SEND_SIGNAL: i64 = 424;
const SYS_PIDFD_OPEN: i64 = 434;

#[repr(C)]
#[derive(Clone, Copy)]
struct UtsNameRaw {
    sysname: [u8; 65],
    nodename: [u8; 65],
    release: [u8; 65],
    version: [u8; 65],
    machine: [u8; 65],
    domainname: [u8; 65],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SysInfoRaw {
    uptime: i64,
    loads: [u64; 3],
    totalram: u64,
    freeram: u64,
    sharedram: u64,
    bufferram: u64,
    totalswap: u64,
    freeswap: u64,
    procs: u16,
    pad: u16,
    totalhigh: u64,
    freehigh: u64,
    mem_unit: u32,
    _f: [u8; 20],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfReq {
    ifr_name: [u8; 16],
    ifr_data: [u8; 24],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RtEntry {
    rt_pad1: u64,
    rt_dst: SockAddrIn,
    rt_gateway: SockAddrIn,
    rt_genmask: SockAddrIn,
    rt_flags: u16,
    rt_pad2: i16,
    rt_pad3: u64,
    rt_tos: u8,
    rt_class: u8,
    rt_pad4: [i16; 3],
    rt_metric: i16,
    rt_dev: *const i8,
    rt_mtu: u64,
    rt_window: u64,
    rt_irtt: u16,
}

#[repr(C)]
struct SigSet {
    val: [u64; 16],
}

/// Userspace `struct sigaction` matching x86-64 musl and glibc libc ABI.
#[repr(C)]
struct SigAction {
    sa_handler: usize,
    sa_mask: SigSet,
    sa_flags: i32,
    sa_restorer: usize,
}

const SA_RESTART: i32 = 0x1000_0000;
const SYS_CLOSE_RANGE: i64 = 436;

extern "C" {
    fn mount(
        source: *const i8,
        target: *const i8,
        filesystemtype: *const i8,
        mountflags: u64,
        data: *const core::ffi::c_void,
    ) -> i32;
    fn umount2(target: *const i8, flags: i32) -> i32;
    fn sethostname(name: *const i8, len: usize) -> i32;
    fn sync();
    fn reboot(cmd: i32) -> i32;
    fn getpid() -> i32;
    fn getppid() -> i32;
    fn getuid() -> u32;
    fn geteuid() -> u32;
    fn getgid() -> u32;
    fn getegid() -> u32;
    fn setuid(uid: u32) -> i32;
    fn setgid(gid: u32) -> i32;
    fn setgroups(size: usize, list: *const u32) -> i32;
    fn getgroups(size: i32, list: *mut u32) -> i32;
    fn isatty(fd: i32) -> i32;
    fn setsid() -> i32;
    fn setpgid(pid: i32, pgid: i32) -> i32;
    fn tcsetpgrp(fd: i32, pgrp: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn fork() -> i32;
    fn execve(pathname: *const i8, argv: *const *const i8, envp: *const *const i8) -> i32;
    fn _exit(status: i32) -> !;
    fn unshare(flags: i32) -> i32;
    fn chroot(path: *const i8) -> i32;
    fn chdir(path: *const i8) -> i32;
    fn uname(buf: *mut UtsNameRaw) -> i32;
    fn sysinfo(info: *mut SysInfoRaw) -> i32;
    fn open(path: *const i8, flags: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn dup(oldfd: i32) -> i32;
    fn dup2(oldfd: i32, newfd: i32) -> i32;
    fn flock(fd: i32, operation: i32) -> i32;
    fn pipe(fds: *mut i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn send(sockfd: i32, buf: *const core::ffi::c_void, len: usize, flags: i32) -> isize;
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    fn sigaction(signum: i32, act: *const SigAction, oldact: *mut SigAction) -> i32;
    fn syscall(num: i64, ...) -> i64;
}

fn cstr_from_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))
}

fn cstr_from_str(s: &str) -> io::Result<CString> {
    CString::new(s.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "string contains NUL byte"))
}

fn extract_cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

pub fn mount_fs(
    source: &str,
    target: &Path,
    fstype: &str,
    flags: u64,
    data: Option<&str>,
) -> io::Result<()> {
    let c_src = cstr_from_str(source)?;
    let c_tgt = cstr_from_path(target)?;
    let c_fs = cstr_from_str(fstype)?;
    let c_data = match data {
        Some(d) => Some(cstr_from_str(d)?),
        None => None,
    };
    let data_ptr = c_data.as_ref().map_or(core::ptr::null(), |s| {
        s.as_ptr() as *const core::ffi::c_void
    });
    let rc = unsafe {
        mount(
            c_src.as_ptr(),
            c_tgt.as_ptr(),
            c_fs.as_ptr(),
            flags,
            data_ptr,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn umount_fs(target: &Path, flags: i32) -> io::Result<()> {
    let c_tgt = cstr_from_path(target)?;
    let rc = unsafe { umount2(c_tgt.as_ptr(), flags) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn set_hostname(name: &str) -> io::Result<()> {
    let rc = unsafe { sethostname(name.as_ptr() as *const i8, name.len()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn sync_all() {
    unsafe { sync() };
}

// Linux block device ioctl request codes (x86_64)
const BLKRRPART: u64 = 0x125F;
const BLKFLSBUF: u64 = 0x1261;
const BLKSSZGET: u64 = 0x1268;
const BLKGETSIZE64: u64 = 0x8008_1272;

pub fn blk_get_size64(fd: RawFd) -> io::Result<u64> {
    let mut size: u64 = 0;
    let rc = unsafe { ioctl(fd, BLKGETSIZE64, &mut size as *mut u64) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(size)
    }
}

pub fn blk_get_sector_size(fd: RawFd) -> io::Result<u32> {
    let mut sz: i32 = 0;
    let rc = unsafe { ioctl(fd, BLKSSZGET, &mut sz as *mut i32) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else if sz <= 0 {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid block sector size",
        ))
    } else {
        Ok(sz as u32)
    }
}

pub fn blk_flush_buf(fd: RawFd) -> io::Result<()> {
    let rc = unsafe { ioctl(fd, BLKFLSBUF, 0usize) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn blk_reread_partitions(fd: RawFd) -> io::Result<()> {
    let rc = unsafe { ioctl(fd, BLKRRPART, 0usize) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn sys_reboot(cmd: i32) -> io::Result<()> {
    sync_all();
    let rc = unsafe { reboot(cmd) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn pid() -> i32 {
    unsafe { getpid() }
}

pub fn ppid() -> i32 {
    unsafe { getppid() }
}

pub fn uid() -> u32 {
    unsafe { getuid() }
}

pub fn euid() -> u32 {
    unsafe { geteuid() }
}

pub fn gid() -> u32 {
    unsafe { getgid() }
}

pub fn egid() -> u32 {
    unsafe { getegid() }
}

pub fn set_uid(uid: u32) -> io::Result<()> {
    let rc = unsafe { setuid(uid) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn set_gid(gid: u32) -> io::Result<()> {
    let rc = unsafe { setgid(gid) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn set_groups(groups: &[u32]) -> io::Result<()> {
    let ptr = if groups.is_empty() {
        core::ptr::null()
    } else {
        groups.as_ptr()
    };
    let rc = unsafe { setgroups(groups.len(), ptr) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn get_groups() -> io::Result<Vec<u32>> {
    let count = unsafe { getgroups(0, core::ptr::null_mut()) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u32; count as usize];
    let got = unsafe { getgroups(count, buf.as_mut_ptr()) };
    if got < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(got as usize);
    Ok(buf)
}

pub fn is_tty(fd: i32) -> bool {
    unsafe { isatty(fd) != 0 }
}

pub fn create_session() -> io::Result<i32> {
    let rc = unsafe { setsid() };
    if rc >= 0 {
        Ok(rc)
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn set_pgid(target_pid: i32, pgid: i32) -> io::Result<()> {
    let rc = unsafe { setpgid(target_pid, pgid) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn set_foreground_pgrp(fd: RawFd, pgrp: i32) -> io::Result<()> {
    let rc = unsafe { tcsetpgrp(fd, pgrp) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn send_signal(target_pid: i32, sig: i32) -> io::Result<()> {
    let rc = unsafe { kill(target_pid, sig) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn install_signal_handler(sig: i32, handler: extern "C" fn(i32)) -> io::Result<()> {
    let sa = SigAction {
        sa_handler: handler as usize,
        sa_flags: SA_RESTART,
        sa_restorer: 0,
        sa_mask: SigSet { val: [0; 16] },
    };
    let rc = unsafe { sigaction(sig, &sa, core::ptr::null_mut()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn ignore_signal(sig: i32) -> io::Result<()> {
    let sa = SigAction {
        sa_handler: 1, // SIG_IGN
        sa_flags: 0,
        sa_restorer: 0,
        sa_mask: SigSet { val: [0; 16] },
    };
    let rc = unsafe { sigaction(sig, &sa, core::ptr::null_mut()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn reset_signal_default(sig: i32) -> io::Result<()> {
    let sa = SigAction {
        sa_handler: 0, // SIG_DFL
        sa_flags: 0,
        sa_restorer: 0,
        sa_mask: SigSet { val: [0; 16] },
    };
    let rc = unsafe { sigaction(sig, &sa, core::ptr::null_mut()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Restore `SIGPIPE` to its default OS disposition (`SIG_DFL`).
///
/// Rust's `std` runtime sets `SIGPIPE` to `SIG_IGN` at startup so broken pipes
/// surface as `ErrorKind::BrokenPipe`, which makes `println!`/`print!` panic
/// (aborting with `SIGABRT` under `panic = "abort"`). CLI binaries call this at
/// startup so early-closing pipeline readers (e.g. `| head -1`) produce
/// standard silent `SIGPIPE` termination instead of a panic.
pub fn reset_sigpipe() -> io::Result<()> {
    reset_signal_default(SIGPIPE)
}

struct SigpipeIgnoreState {
    depth: usize,
    saved: Option<SigAction>,
}

static SIGPIPE_IGNORE_STATE: Mutex<SigpipeIgnoreState> = Mutex::new(SigpipeIgnoreState {
    depth: 0,
    saved: None,
});

/// Scoped, thread-safe, nesting-safe guard that sets `SIGPIPE` to `SIG_IGN` on
/// outermost entry and restores the saved disposition when the last active
/// guard drops (even if guards are dropped out of order). Used around library
/// socket/TLS I/O (such as HTTP fetches) in CLI binaries that otherwise run
/// with `SIGPIPE = SIG_DFL`.
pub struct SigpipeIgnoreGuard {
    active: bool,
}

impl SigpipeIgnoreGuard {
    pub fn enter() -> Self {
        let mut state = SIGPIPE_IGNORE_STATE
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if state.depth == 0 {
            let mut prev = SigAction {
                sa_handler: 0,
                sa_mask: SigSet { val: [0; 16] },
                sa_flags: 0,
                sa_restorer: 0,
            };
            let ign = SigAction {
                sa_handler: 1, // SIG_IGN
                sa_flags: 0,
                sa_restorer: 0,
                sa_mask: SigSet { val: [0; 16] },
            };
            let rc = unsafe { sigaction(SIGPIPE, &ign, &mut prev) };
            if rc != 0 {
                return Self { active: false };
            }
            state.saved = Some(prev);
        }
        state.depth += 1;
        Self { active: true }
    }
}

impl Drop for SigpipeIgnoreGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut state = SIGPIPE_IGNORE_STATE
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if state.depth > 0 {
            state.depth -= 1;
            if state.depth == 0 {
                if let Some(prev) = state.saved.take() {
                    unsafe {
                        let _ = sigaction(SIGPIPE, &prev, core::ptr::null_mut());
                    }
                }
            }
        }
    }
}

/// Write all of `data` to connected socket `fd` with `MSG_NOSIGNAL`, so a peer
/// close returns `ErrorKind::BrokenPipe` rather than raising `SIGPIPE` even
/// when the process has restored `SIGPIPE` to `SIG_DFL`.
pub fn send_all_nosignal(fd: RawFd, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let n = unsafe {
            send(
                fd,
                data.as_ptr() as *const core::ffi::c_void,
                data.len(),
                MSG_NOSIGNAL,
            )
        };
        if n > 0 {
            data = &data[n as usize..];
        } else if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write whole buffer to socket",
            ));
        } else {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    Exited(i32),
    Signaled(i32),
    Stopped(i32),
    Other(i32),
}

impl WaitOutcome {
    pub fn from_raw(status: i32) -> Self {
        let low = status & 0x7f;
        if low == 0 {
            WaitOutcome::Exited((status >> 8) & 0xff)
        } else if low == 0x7f {
            WaitOutcome::Stopped((status >> 8) & 0xff)
        } else {
            WaitOutcome::Signaled(low)
        }
    }

    pub fn exit_code(self) -> i32 {
        match self {
            WaitOutcome::Exited(code) => code,
            WaitOutcome::Signaled(sig) => 128 + sig,
            WaitOutcome::Stopped(sig) => 128 + sig,
            WaitOutcome::Other(_) => 1,
        }
    }
}

pub fn waitpid_nohang(target_pid: i32) -> io::Result<Option<(i32, WaitOutcome)>> {
    let mut status: i32 = 0;
    let rc = unsafe { waitpid(target_pid, &mut status, WNOHANG) };
    if rc > 0 {
        Ok(Some((rc, WaitOutcome::from_raw(status))))
    } else if rc == 0 {
        Ok(None)
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn waitpid_blocking(target_pid: i32) -> io::Result<(i32, WaitOutcome)> {
    loop {
        let mut status: i32 = 0;
        let rc = unsafe { waitpid(target_pid, &mut status, 0) };
        if rc > 0 {
            return Ok((rc, WaitOutcome::from_raw(status)));
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Fork the current process. Returns `Ok(0)` in child, `Ok(child_pid)` in parent.
///
/// # Safety
/// Must only be called in single-threaded contexts or when the child calls only
/// async-signal-safe operations before `execve`/`_exit`.
pub unsafe fn fork_process() -> io::Result<i32> {
    let rc = fork();
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// Replace current process image with `path`, `argv`, and `envp`.
pub fn exec_program(path: &Path, argv: &[String], envp: &[String]) -> io::Error {
    let c_path = match cstr_from_path(path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let mut c_args: Vec<CString> = Vec::with_capacity(argv.len());
    for a in argv {
        match cstr_from_str(a) {
            Ok(s) => c_args.push(s),
            Err(e) => return e,
        }
    }
    let mut c_envs: Vec<CString> = Vec::with_capacity(envp.len());
    for e in envp {
        match cstr_from_str(e) {
            Ok(s) => c_envs.push(s),
            Err(err) => return err,
        }
    }
    let mut arg_ptrs: Vec<*const i8> = c_args.iter().map(|s| s.as_ptr()).collect();
    arg_ptrs.push(core::ptr::null());
    let mut env_ptrs: Vec<*const i8> = c_envs.iter().map(|s| s.as_ptr()).collect();
    env_ptrs.push(core::ptr::null());

    unsafe {
        execve(c_path.as_ptr(), arg_ptrs.as_ptr(), env_ptrs.as_ptr());
    }
    io::Error::last_os_error()
}

pub fn exit_now(code: i32) -> ! {
    unsafe { _exit(code) }
}

/// Close every file descriptor strictly greater than `min_fd` in the current
/// process. Uses `close_range(2)` when supported by the kernel, falling back to
/// complete `/proc/self/fd` enumeration. Fails closed with `Err` if neither
/// mechanism can establish that all inherited descriptors were closed.
pub fn close_fds_above(min_fd: i32) -> io::Result<()> {
    let first = min_fd.saturating_add(1).max(0);
    let rc = unsafe { syscall(SYS_CLOSE_RANGE, first as i64, u32::MAX as i64, 0i64) };
    if rc == 0 {
        return Ok(());
    }

    let entries = std::fs::read_dir("/proc/self/fd")?;
    let mut fds = Vec::new();
    for entry_res in entries {
        let entry = entry_res?;
        let name = entry.file_name();
        let name_str = name.to_str().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "non-UTF-8 entry in /proc/self/fd",
            )
        })?;
        let fd = name_str.parse::<i32>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("non-numeric entry '{}' in /proc/self/fd", name_str),
            )
        })?;
        if fd >= first {
            fds.push(fd);
        }
    }
    for fd in fds {
        close_raw(fd);
    }
    Ok(())
}

pub fn unshare_namespaces(flags: i32) -> io::Result<()> {
    let rc = unsafe { unshare(flags) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn chroot_dir(path: &Path) -> io::Result<()> {
    let c_path = cstr_from_path(path)?;
    let rc = unsafe { chroot(c_path.as_ptr()) };
    if rc == 0 {
        let rc2 = unsafe { chdir(c"/".as_ptr()) };
        if rc2 == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn pivot_root_dir(new_root: &Path, put_old: &Path) -> io::Result<()> {
    let c_new = cstr_from_path(new_root)?;
    let c_old = cstr_from_path(put_old)?;
    let rc = unsafe { syscall(SYS_PIVOT_ROOT, c_new.as_ptr(), c_old.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn open_raw(path: &Path, flags: i32, mode: u32) -> io::Result<RawFd> {
    let c_path = cstr_from_path(path)?;
    let fd = unsafe { open(c_path.as_ptr(), flags, mode) };
    if fd >= 0 {
        Ok(fd)
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn close_raw(fd: RawFd) {
    unsafe {
        let _ = close(fd);
    }
}

pub fn dup2_raw(oldfd: RawFd, newfd: RawFd) -> io::Result<()> {
    let rc = unsafe { dup2(oldfd, newfd) };
    if rc >= 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn create_pipe() -> io::Result<(RawFd, RawFd)> {
    let mut fds = [0i32; 2];
    let rc = unsafe { pipe(fds.as_mut_ptr()) };
    if rc == 0 {
        Ok((fds[0], fds[1]))
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn set_cloexec(fd: RawFd) -> io::Result<()> {
    let rc = unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn create_pipe_cloexec() -> io::Result<(RawFd, RawFd)> {
    let (r, w) = create_pipe()?;
    if let Err(e) = set_cloexec(r).and_then(|()| set_cloexec(w)) {
        close_raw(r);
        close_raw(w);
        return Err(e);
    }
    Ok((r, w))
}

pub fn dup_cloexec(oldfd: RawFd) -> io::Result<RawFd> {
    let fd = unsafe { fcntl(oldfd, F_DUPFD_CLOEXEC, 0) };
    if fd >= 0 {
        return Ok(fd);
    }
    let fd2 = unsafe { dup(oldfd) };
    if fd2 < 0 {
        return Err(io::Error::last_os_error());
    }
    if let Err(e) = set_cloexec(fd2) {
        close_raw(fd2);
        return Err(e);
    }
    Ok(fd2)
}

pub fn flock_raw(fd: RawFd, op: i32) -> io::Result<()> {
    loop {
        let rc = unsafe { flock(fd, op) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

pub fn pidfd_open(target_pid: i32, flags: u32) -> io::Result<RawFd> {
    let rc = unsafe { syscall(SYS_PIDFD_OPEN, target_pid as i64, flags as i64) };
    if rc >= 0 {
        Ok(rc as RawFd)
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn pidfd_send_signal(pidfd: RawFd, sig: i32) -> io::Result<()> {
    let rc = unsafe {
        syscall(
            SYS_PIDFD_SEND_SIGNAL,
            pidfd as i64,
            sig as i64,
            0usize,
            0usize,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn set_nonblocking(fd: RawFd, nonblock: bool) -> io::Result<()> {
    let flags = unsafe { fcntl(fd, F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let next = if nonblock {
        flags | O_NONBLOCK
    } else {
        flags & !O_NONBLOCK
    };
    let rc = unsafe { fcntl(fd, F_SETFL, next) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[derive(Debug, Clone)]
pub struct UtsInfo {
    pub sysname: String,
    pub nodename: String,
    pub release: String,
    pub version: String,
    pub machine: String,
}

pub fn get_uname() -> io::Result<UtsInfo> {
    let mut raw = UtsNameRaw {
        sysname: [0; 65],
        nodename: [0; 65],
        release: [0; 65],
        version: [0; 65],
        machine: [0; 65],
        domainname: [0; 65],
    };
    let rc = unsafe { uname(&mut raw) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(UtsInfo {
        sysname: extract_cstr(&raw.sysname),
        nodename: extract_cstr(&raw.nodename),
        release: extract_cstr(&raw.release),
        version: extract_cstr(&raw.version),
        machine: extract_cstr(&raw.machine),
    })
}

#[derive(Debug, Clone, Copy)]
pub struct SystemInfo {
    pub uptime_secs: i64,
    pub total_ram_bytes: u64,
    pub free_ram_bytes: u64,
    pub procs: u16,
}

pub fn get_sysinfo() -> io::Result<SystemInfo> {
    let mut raw = SysInfoRaw {
        uptime: 0,
        loads: [0; 3],
        totalram: 0,
        freeram: 0,
        sharedram: 0,
        bufferram: 0,
        totalswap: 0,
        freeswap: 0,
        procs: 0,
        pad: 0,
        totalhigh: 0,
        freehigh: 0,
        mem_unit: 1,
        _f: [0; 20],
    };
    let rc = unsafe { sysinfo(&mut raw) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let unit = (raw.mem_unit.max(1)) as u64;
    Ok(SystemInfo {
        uptime_secs: raw.uptime,
        total_ram_bytes: raw.totalram.saturating_mul(unit),
        free_ram_bytes: raw.freeram.saturating_mul(unit),
        procs: raw.procs,
    })
}

fn open_inet_ioctl_socket() -> io::Result<RawFd> {
    let fd = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd >= 0 {
        Ok(fd)
    } else {
        // Fallback without SOCK_CLOEXEC if needed
        let fd2 = unsafe { socket(AF_INET, SOCK_DGRAM, 0) };
        if fd2 >= 0 {
            Ok(fd2)
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

fn make_ifreq(ifname: &str) -> io::Result<IfReq> {
    let bytes = ifname.as_bytes();
    if bytes.is_empty() || bytes.len() >= 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name must be 1..=15 bytes",
        ));
    }
    let mut req = IfReq {
        ifr_name: [0; 16],
        ifr_data: [0; 24],
    };
    req.ifr_name[..bytes.len()].copy_from_slice(bytes);
    Ok(req)
}

fn make_sockaddr_in(ip: Ipv4Addr) -> SockAddrIn {
    SockAddrIn {
        sin_family: AF_INET as u16,
        sin_port: 0,
        sin_addr: u32::from_ne_bytes(ip.octets()),
        sin_zero: [0; 8],
    }
}

fn write_sockaddr_to_ifreq(req: &mut IfReq, addr: SockAddrIn) {
    let bytes: [u8; 16] = unsafe { core::mem::transmute(addr) };
    req.ifr_data[..16].copy_from_slice(&bytes);
}

fn read_sockaddr_from_ifreq(req: &IfReq) -> Ipv4Addr {
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&req.ifr_data[..16]);
    let sa: SockAddrIn = unsafe { core::mem::transmute(raw) };
    Ipv4Addr::from(sa.sin_addr.to_ne_bytes())
}

#[derive(Debug, Clone)]
pub struct IfaceStatus {
    pub name: String,
    pub up: bool,
    pub running: bool,
    pub addr: Option<Ipv4Addr>,
    pub netmask: Option<Ipv4Addr>,
    pub mtu: Option<i32>,
}

pub fn query_interface(ifname: &str) -> io::Result<IfaceStatus> {
    let fd = open_inet_ioctl_socket()?;
    let res = (|| {
        let mut req = make_ifreq(ifname)?;
        if unsafe { ioctl(fd, SIOCGIFFLAGS, &mut req) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let flags = i16::from_ne_bytes([req.ifr_data[0], req.ifr_data[1]]);

        let mut addr_req = make_ifreq(ifname)?;
        let addr = if unsafe { ioctl(fd, SIOCGIFADDR, &mut addr_req) } == 0 {
            Some(read_sockaddr_from_ifreq(&addr_req))
        } else {
            None
        };

        let mut mask_req = make_ifreq(ifname)?;
        let netmask = if unsafe { ioctl(fd, SIOCGIFNETMASK, &mut mask_req) } == 0 {
            Some(read_sockaddr_from_ifreq(&mask_req))
        } else {
            None
        };

        let mut mtu_req = make_ifreq(ifname)?;
        let mtu = if unsafe { ioctl(fd, SIOCGIFMTU, &mut mtu_req) } == 0 {
            Some(i32::from_ne_bytes([
                mtu_req.ifr_data[0],
                mtu_req.ifr_data[1],
                mtu_req.ifr_data[2],
                mtu_req.ifr_data[3],
            ]))
        } else {
            None
        };

        Ok(IfaceStatus {
            name: ifname.to_string(),
            up: (flags & IFF_UP) != 0,
            running: (flags & IFF_RUNNING) != 0,
            addr,
            netmask,
            mtu,
        })
    })();
    close_raw(fd);
    res
}

pub fn configure_ipv4_interface(ifname: &str, addr: Ipv4Addr, netmask: Ipv4Addr) -> io::Result<()> {
    let fd = open_inet_ioctl_socket()?;
    let res = (|| {
        let mut addr_req = make_ifreq(ifname)?;
        write_sockaddr_to_ifreq(&mut addr_req, make_sockaddr_in(addr));
        if unsafe { ioctl(fd, SIOCSIFADDR, &mut addr_req) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let mut mask_req = make_ifreq(ifname)?;
        write_sockaddr_to_ifreq(&mut mask_req, make_sockaddr_in(netmask));
        if unsafe { ioctl(fd, SIOCSIFNETMASK, &mut mask_req) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let mut flags_req = make_ifreq(ifname)?;
        let cur_flags = if unsafe { ioctl(fd, SIOCGIFFLAGS, &mut flags_req) } == 0 {
            i16::from_ne_bytes([flags_req.ifr_data[0], flags_req.ifr_data[1]])
        } else {
            0
        };
        let new_flags = cur_flags | IFF_UP | IFF_RUNNING;
        let bytes = new_flags.to_ne_bytes();
        flags_req.ifr_data[0] = bytes[0];
        flags_req.ifr_data[1] = bytes[1];
        if unsafe { ioctl(fd, SIOCSIFFLAGS, &mut flags_req) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    close_raw(fd);
    res
}

pub fn add_default_gateway(ifname: &str, gateway: Ipv4Addr) -> io::Result<()> {
    let fd = open_inet_ioctl_socket()?;
    let c_dev = cstr_from_str(ifname)?;
    let rt = RtEntry {
        rt_pad1: 0,
        rt_dst: make_sockaddr_in(Ipv4Addr::UNSPECIFIED),
        rt_gateway: make_sockaddr_in(gateway),
        rt_genmask: make_sockaddr_in(Ipv4Addr::UNSPECIFIED),
        rt_flags: RTF_UP | RTF_GATEWAY,
        rt_pad2: 0,
        rt_pad3: 0,
        rt_tos: 0,
        rt_class: 0,
        rt_pad4: [0; 3],
        rt_metric: 0,
        rt_dev: c_dev.as_ptr(),
        rt_mtu: 0,
        rt_window: 0,
        rt_irtt: 0,
    };
    let rc = unsafe { ioctl(fd, SIOCADDRT, &rt) };
    let res = if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    };
    close_raw(fd);
    res
}

pub fn prefix_len_to_netmask(prefix: u8) -> Option<Ipv4Addr> {
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    Some(Ipv4Addr::from(mask))
}

pub fn parse_cidr_v4(s: &str) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let (ip_str, prefix_str) = s.split_once('/')?;
    let ip: Ipv4Addr = ip_str.trim().parse().ok()?;
    let prefix: u8 = prefix_str.trim().parse().ok()?;
    let mask = prefix_len_to_netmask(prefix)?;
    Some((ip, mask))
}

/// Ensure a path's `OsStr` is non-empty.
pub fn is_nonempty_os(s: &OsStr) -> bool {
    !s.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cidr_parsing() {
        let (ip, mask) = parse_cidr_v4("10.0.2.15/24").unwrap();
        assert_eq!(ip, Ipv4Addr::new(10, 0, 2, 15));
        assert_eq!(mask, Ipv4Addr::new(255, 255, 255, 0));

        let (lo, lo_mask) = parse_cidr_v4("127.0.0.1/8").unwrap();
        assert_eq!(lo, Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(lo_mask, Ipv4Addr::new(255, 0, 0, 0));

        assert!(parse_cidr_v4("10.0.2.15/33").is_none());
        assert!(parse_cidr_v4("not-an-ip/24").is_none());
    }

    #[test]
    fn test_wait_outcome_decoding() {
        assert_eq!(WaitOutcome::from_raw(0), WaitOutcome::Exited(0));
        assert_eq!(WaitOutcome::from_raw(42 << 8), WaitOutcome::Exited(42));
        assert_eq!(WaitOutcome::from_raw(9), WaitOutcome::Signaled(9));
        assert_eq!(WaitOutcome::from_raw(9).exit_code(), 137);
    }

    #[test]
    fn test_uname_and_sysinfo_on_host() {
        let u = get_uname().expect("uname");
        assert!(!u.sysname.is_empty());
        assert!(!u.machine.is_empty());

        let si = get_sysinfo().expect("sysinfo");
        assert!(si.total_ram_bytes > 0);
    }

    #[test]
    fn test_rtentry_size_matches_linux_x86_64() {
        assert_eq!(core::mem::size_of::<RtEntry>(), 120);
        assert_eq!(core::mem::size_of::<IfReq>(), 40);
        // Verify libc `struct sigaction` x86_64 musl/glibc layout:
        // sa_handler(0..8), sa_mask(8..136), sa_flags(136..140), pad(140..144), sa_restorer(144..152).
        assert_eq!(core::mem::size_of::<SigAction>(), 152);
        assert_eq!(core::mem::offset_of!(SigAction, sa_handler), 0);
        assert_eq!(core::mem::offset_of!(SigAction, sa_mask), 8);
        assert_eq!(core::mem::offset_of!(SigAction, sa_flags), 136);
        assert_eq!(core::mem::offset_of!(SigAction, sa_restorer), 144);
    }

    #[test]
    fn test_sigaction_install_preserves_sa_restart_and_empty_mask() {
        extern "C" fn dummy_handler(_: i32) {}
        let mut prev = SigAction {
            sa_handler: 0,
            sa_mask: SigSet { val: [0; 16] },
            sa_flags: 0,
            sa_restorer: 0,
        };
        let mut installed = SigAction {
            sa_handler: 0,
            sa_mask: SigSet { val: [0; 16] },
            sa_flags: 0,
            sa_restorer: 0,
        };
        unsafe {
            assert_eq!(sigaction(SIGUSR1, core::ptr::null(), &mut prev), 0);
        }
        install_signal_handler(SIGUSR1, dummy_handler).expect("install SIGUSR1");
        unsafe {
            assert_eq!(sigaction(SIGUSR1, core::ptr::null(), &mut installed), 0);
            let _ = sigaction(SIGUSR1, &prev, core::ptr::null_mut());
        }
        assert_eq!(installed.sa_handler, dummy_handler as *const () as usize);
        assert_ne!(installed.sa_flags & SA_RESTART, 0);
        assert_eq!(installed.sa_mask.val[0], 0);
    }

    #[test]
    fn test_pidfd_and_flock_on_host() {
        let pfd = pidfd_open(pid(), 0).expect("pidfd_open(self)");
        assert!(pidfd_send_signal(pfd, 0).is_ok());
        close_raw(pfd);

        let path = std::env::temp_dir().join(format!("nilix-ipc-flock-{}.lock", pid()));
        let fd = open_raw(&path, O_RDWR | O_CREAT, 0o600).expect("open lock");
        flock_raw(fd, LOCK_EX | LOCK_NB).expect("flock LOCK_EX");
        flock_raw(fd, LOCK_UN).expect("flock LOCK_UN");
        close_raw(fd);
        let _ = std::fs::remove_file(&path);
    }
}
