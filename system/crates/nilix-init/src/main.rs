//! `nilix-init` — Nilix PID 1 bootstrapper and declarative service supervisor.
//!
//! Responsibilities:
//! 1. Establish standard Linux FHS symlinks when rootfs resides on `/mnt`.
//! 2. Mount essential virtual filesystems (`/proc`, `/sys`, `/dev/pts`, `/tmp`, `/run`, `/sys/fs/cgroup`).
//! 3. Configure hostname and standard system environment.
//! 4. Load `/etc/nilix/services/*.conf` in topological dependency order.
//! 5. Run `oneshot` units, supervise `simple` daemons with restart policies and log files.
//! 6. Serve `/run/nilix/init.sock` (`AF_UNIX`) for `nilixctl` control commands.
//! 7. Reap orphan zombies (`SIGCHLD`), run optional boot script or interactive shell,
//!    and coordinate clean shutdown (`SIGTERM` -> `SIGKILL` -> `sync`).

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use nilix_ipc::protocol::{ControlRequest, ControlResponse, DEFAULT_SOCKET_PATH};
use nilix_ipc::sys::{
    self, WaitOutcome, LINUX_REBOOT_CMD_POWER_OFF, LINUX_REBOOT_CMD_RESTART, MS_BIND, MS_NODEV,
    MS_NOEXEC, MS_NOSUID, MS_RDONLY, SIGCHLD, SIGINT, SIGKILL, SIGTERM,
};
use nilix_ipc::unit::{load_units_from_dir, RestartPolicy, ServiceType, ServiceUnit};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_sig(_sig: i32) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

// Keep SIGCHLD caught with SA_RESTART. The main loop reaps children on every pass.
extern "C" fn handle_sigchld(_sig: i32) {}

fn install_signal_handlers() {
    let _ = sys::install_signal_handler(SIGTERM, handle_shutdown_sig);
    let _ = sys::install_signal_handler(SIGINT, handle_shutdown_sig);
    let _ = sys::install_signal_handler(SIGCHLD, handle_sigchld);
}

fn exited_children() -> impl Iterator<Item = (i32, WaitOutcome)> {
    std::iter::from_fn(|| sys::waitpid_nohang(-1).ok().flatten())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceState {
    Stopped,
    Running,
    Exited,
    Failed,
}

impl ServiceState {
    fn as_str(self) -> &'static str {
        match self {
            ServiceState::Stopped => "stopped",
            ServiceState::Running => "running",
            ServiceState::Exited => "exited",
            ServiceState::Failed => "failed",
        }
    }
}

struct ManagedService {
    unit: ServiceUnit,
    state: ServiceState,
    pid: Option<i32>,
    last_exit: Option<i32>,
    restarts: u32,
    next_restart_at: Option<Instant>,
    manually_stopped: bool,
    log_path: PathBuf,
}

impl ManagedService {
    fn new(unit: ServiceUnit, log_dir: &Path) -> Self {
        let log_path = log_dir.join(format!("{}.log", unit.name));
        Self {
            unit,
            state: ServiceState::Stopped,
            pid: None,
            last_exit: None,
            restarts: 0,
            next_restart_at: None,
            manually_stopped: false,
            log_path,
        }
    }

    fn summary_line(&self) -> String {
        let pid_str = self
            .pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".to_string());
        let exit_str = self
            .last_exit
            .map(|c| c.to_string())
            .unwrap_or_else(|| "-".to_string());
        let ty = match self.unit.service_type {
            ServiceType::Simple => "simple",
            ServiceType::Oneshot => "oneshot",
        };
        format!(
            "{}\t{}\t{}\tpid={}\texit={}\trestarts={}",
            self.unit.name,
            ty,
            self.state.as_str(),
            pid_str,
            exit_str,
            self.restarts
        )
    }

    fn detail_lines(&self) -> Vec<String> {
        vec![
            format!("name: {}", self.unit.name),
            format!("description: {}", self.unit.description),
            format!(
                "type: {}",
                match self.unit.service_type {
                    ServiceType::Simple => "simple",
                    ServiceType::Oneshot => "oneshot",
                }
            ),
            format!("state: {}", self.state.as_str()),
            format!(
                "pid: {}",
                self.pid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".to_string())
            ),
            format!(
                "last_exit: {}",
                self.last_exit
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "-".to_string())
            ),
            format!("restarts: {}", self.restarts),
            format!("exec: {}", self.unit.exec.join(" ")),
            format!("log: {}", self.log_path.display()),
        ]
    }
}

struct InitConfig {
    services_dir: PathBuf,
    log_dir: PathBuf,
    socket_path: PathBuf,
    boot_script: Option<PathBuf>,
    shell_path: Option<PathBuf>,
    do_mounts: bool,
    do_fhs_links: bool,
    do_reboot_syscall: bool,
}

impl InitConfig {
    fn from_args(args: &[String]) -> Result<Self, String> {
        let is_pid1 = sys::pid() == 1;
        let mut cfg = Self {
            services_dir: PathBuf::from("/etc/nilix/services"),
            log_dir: PathBuf::from("/var/log/nilix"),
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            boot_script: None,
            shell_path: None,
            do_mounts: is_pid1,
            do_fhs_links: is_pid1,
            do_reboot_syscall: is_pid1,
        };

        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--services" => {
                    i += 1;
                    cfg.services_dir =
                        PathBuf::from(args.get(i).ok_or("--services requires a path")?);
                }
                "--log-dir" => {
                    i += 1;
                    cfg.log_dir = PathBuf::from(args.get(i).ok_or("--log-dir requires a path")?);
                }
                "--socket" => {
                    i += 1;
                    cfg.socket_path = PathBuf::from(args.get(i).ok_or("--socket requires a path")?);
                }
                "--script" => {
                    i += 1;
                    cfg.boot_script = Some(PathBuf::from(
                        args.get(i).ok_or("--script requires a path")?,
                    ));
                }
                "--shell" => {
                    i += 1;
                    cfg.shell_path =
                        Some(PathBuf::from(args.get(i).ok_or("--shell requires a path")?));
                }
                "--no-mount" => {
                    cfg.do_mounts = false;
                    cfg.do_fhs_links = false;
                }
                "--no-reboot" => {
                    cfg.do_reboot_syscall = false;
                }
                "--help" | "-h" => {
                    println!("Usage: nilix-init [--services DIR] [--log-dir DIR] [--socket PATH] [--script FILE] [--shell BIN] [--no-mount] [--no-reboot]");
                    std::process::exit(0);
                }
                other => return Err(format!("unknown argument: {}", other)),
            }
            i += 1;
        }
        Ok(cfg)
    }
}

fn ensure_dir(path: &Path) {
    let _ = fs::create_dir_all(path);
}

fn setup_fhs_from_mnt() {
    let mnt = Path::new("/mnt");
    if !mnt.exists() {
        return;
    }
    let dirs = [
        "boot", "lib", "lib64", "bin", "sbin", "usr", "etc", "var", "opt", "root", "home",
    ];
    for name in dirs {
        let src = mnt.join(name);
        let dst = Path::new("/").join(name);
        if src.exists() && fs::symlink_metadata(&dst).is_err() {
            if let Err(e) = symlink(&src, &dst) {
                eprintln!(
                    "[nilix-init] warn: symlink {} -> {}: {}",
                    dst.display(),
                    src.display(),
                    e
                );
            }
        }
    }
}

fn try_mount(source: &str, target: &str, fstype: &str, flags: u64, data: Option<&str>) {
    let path = Path::new(target);
    ensure_dir(path);
    if let Err(e) = sys::mount_fs(source, path, fstype, flags, data) {
        // EBUSY (16) or EEXIST (17) is expected when kernel already mounted /proc, /sys, /dev.
        let code = e.raw_os_error().unwrap_or(0);
        if code != 16 && code != 17 {
            eprintln!(
                "[nilix-init] note: mount {} on {} ({}): {}",
                source, target, fstype, e
            );
        }
    }
}

fn mount_early_filesystems() {
    try_mount(
        "proc",
        "/proc",
        "proc",
        MS_NOSUID | MS_NODEV | MS_NOEXEC,
        None,
    );
    try_mount(
        "sysfs",
        "/sys",
        "sysfs",
        MS_NOSUID | MS_NODEV | MS_NOEXEC,
        None,
    );
    try_mount("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, None);
    try_mount("tmpfs", "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV, None);
    try_mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, None);
    try_mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, None);
    try_mount(
        "cgroup2",
        "/sys/fs/cgroup",
        "cgroup2",
        MS_NOSUID | MS_NODEV | MS_NOEXEC,
        None,
    );
    ensure_dir(Path::new("/run/nilix"));
    ensure_dir(Path::new("/run/nilix/containers"));
    ensure_dir(Path::new("/var/log/nilix"));
    mount_esp_from_fstab();
}

fn parse_fstab_esp_entry(fstab_text: &str) -> Option<(String, String)> {
    for raw_line in fstab_text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split_ascii_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let source = cols[0];
        let target = cols[1];
        let fstype = cols[2];
        if (target == "/boot/efi" || target == "/mnt/boot/efi")
            && matches!(fstype, "vfat" | "fat32" | "msdos")
        {
            return Some((source.to_string(), target.to_string()));
        }
    }
    None
}

fn format_gpt_mixed_endian_uuid(raw: &[u8]) -> Option<String> {
    if raw.len() != 16 {
        return None;
    }
    let d1 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let d2 = u16::from_le_bytes([raw[4], raw[5]]);
    let d3 = u16::from_le_bytes([raw[6], raw[7]]);
    Some(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d1, d2, d3, raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    ))
}

fn find_gpt_part_index_for_uuid<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    target_uuid_lower: &str,
) -> Option<u32> {
    use std::io::SeekFrom;
    const SECTOR: u64 = 512;
    let mut hdr = [0u8; 512];
    reader.seek(SeekFrom::Start(SECTOR)).ok()?;
    reader.read_exact(&mut hdr).ok()?;
    if &hdr[0..8] != b"EFI PART" {
        return None;
    }
    let entries_lba = u64::from_le_bytes(hdr[72..80].try_into().ok()?);
    let num_entries = u32::from_le_bytes(hdr[80..84].try_into().ok()?).min(128);
    let entry_size = u32::from_le_bytes(hdr[84..88].try_into().ok()?);
    if !(128..=512).contains(&entry_size) || num_entries == 0 {
        return None;
    }
    let table_offset = entries_lba.checked_mul(SECTOR)?;
    let table_len = (num_entries as usize).checked_mul(entry_size as usize)?;
    if table_len > 256 * 1024 {
        return None;
    }
    let mut table = vec![0u8; table_len];
    reader.seek(SeekFrom::Start(table_offset)).ok()?;
    reader.read_exact(&mut table).ok()?;

    for idx in 0..(num_entries as usize) {
        let base = idx * (entry_size as usize);
        let type_guid = &table[base..base + 16];
        if type_guid.iter().all(|&b| b == 0) {
            continue;
        }
        let unique_guid = &table[base + 16..base + 32];
        if let Some(uuid) = format_gpt_mixed_endian_uuid(unique_guid) {
            if uuid == target_uuid_lower {
                return Some((idx + 1) as u32);
            }
        }
    }
    None
}

fn format_partition_dev_path(disk_name: &str, part_num: u32) -> String {
    let needs_p = disk_name
        .bytes()
        .last()
        .map(|b| b.is_ascii_digit())
        .unwrap_or(false);
    if needs_p {
        format!("/dev/{}p{}", disk_name, part_num)
    } else {
        format!("/dev/{}{}", disk_name, part_num)
    }
}

fn is_whole_disk_dev_name(name: &str) -> bool {
    let b = name.as_bytes();
    // Standard virtio/SCSI/IDE/Xen whole disks: vda..vdz, sda..sdz, hda..hdz, xvda..xvdz
    if (name.starts_with("vd") || name.starts_with("sd") || name.starts_with("hd"))
        && b.len() >= 3
        && b[2..].iter().all(|c| c.is_ascii_lowercase())
    {
        return true;
    }
    if name.starts_with("xvd") && b.len() >= 4 && b[3..].iter().all(|c| c.is_ascii_lowercase()) {
        return true;
    }
    // NVMe namespaces: nvme<ctrl>n<ns> (without trailing p<part>)
    if let Some(rest) = name.strip_prefix("nvme") {
        if let Some((ctrl, ns)) = rest.split_once('n') {
            if !ctrl.is_empty()
                && ctrl.bytes().all(|c| c.is_ascii_digit())
                && !ns.is_empty()
                && ns.bytes().all(|c| c.is_ascii_digit())
            {
                return true;
            }
        }
    }
    false
}

fn discover_whole_disk_devices() -> Vec<String> {
    let mut disks: Vec<String> = Vec::new();
    if let Ok(entries) = fs::read_dir("/dev") {
        for entry in entries.flatten() {
            if let Ok(name) = entry.file_name().into_string() {
                if is_whole_disk_dev_name(&name) {
                    disks.push(name);
                }
            }
        }
    }
    for fallback in [
        "vda", "vdb", "vdc", "vdd", "sda", "sdb", "sdc", "sdd", "nvme0n1", "nvme1n1", "hda", "xvda",
    ] {
        if !disks.iter().any(|d| d == fallback) {
            disks.push(fallback.to_string());
        }
    }
    disks.sort();
    disks
}

fn resolve_esp_source_device(source: &str) -> Option<String> {
    if source.starts_with("/dev/") {
        return Some(source.to_string());
    }
    let target_uuid = source
        .strip_prefix("PARTUUID=")?
        .trim()
        .to_ascii_lowercase();
    if target_uuid.is_empty() {
        return None;
    }
    for disk in discover_whole_disk_devices() {
        let dev_path = format!("/dev/{}", disk);
        if let Ok(mut file) = fs::File::open(&dev_path) {
            if let Some(part_num) = find_gpt_part_index_for_uuid(&mut file, &target_uuid) {
                return Some(format_partition_dev_path(&disk, part_num));
            }
        }
    }
    None
}

fn mount_esp_from_fstab() {
    if let Ok(cmdline) = fs::read_to_string("/proc/cmdline") {
        if cmdline.split_ascii_whitespace().any(|t| t == "root=live") {
            return;
        }
    }
    if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
        let already = mounts.lines().any(|line| {
            let mut cols = line.split_ascii_whitespace();
            let _dev = cols.next();
            let target = cols.next();
            let fstype = cols.next();
            matches!(target, Some("/boot/efi") | Some("/mnt/boot/efi"))
                && matches!(fstype, Some("vfat") | Some("fat32") | Some("msdos"))
        });
        if already {
            return;
        }
    }
    let fstab_text = fs::read_to_string("/etc/fstab")
        .or_else(|_| fs::read_to_string("/mnt/etc/fstab"))
        .ok();
    let Some(fstab) = fstab_text else {
        return;
    };
    let Some((source, target)) = parse_fstab_esp_entry(&fstab) else {
        return;
    };
    let Some(dev_path) = resolve_esp_source_device(&source) else {
        eprintln!(
            "[nilix-init] warn: unable to resolve ESP device '{}' from fstab",
            source
        );
        return;
    };
    let mount_path = Path::new(&target);
    ensure_dir(mount_path);
    match sys::mount_fs(&dev_path, mount_path, "vfat", 0, Some("umask=0077")) {
        Ok(()) => {
            println!(
                "[nilix-init] mounted ESP {} on {} (vfat, rw)",
                dev_path, target
            );
        }
        Err(e) => {
            let code = e.raw_os_error().unwrap_or(0);
            if code != 16 && code != 17 {
                eprintln!(
                    "[nilix-init] warn: failed mounting ESP {} on {}: {}",
                    dev_path, target, e
                );
            }
        }
    }
}

fn configure_hostname_and_env() {
    let hostname = fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "nilix".to_string());
    let _ = sys::set_hostname(&hostname);

    env::set_var(
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    );
    if env::var_os("HOME").is_none() {
        env::set_var("HOME", "/root");
    }
    if env::var_os("TMPDIR").is_none() {
        env::set_var("TMPDIR", "/tmp");
    }
    if env::var_os("TERM").is_none() {
        env::set_var("TERM", "vt100");
    }
}

fn spawn_service_process(svc: &ManagedService) -> Result<i32, String> {
    if svc.unit.exec.is_empty() {
        return Err("empty exec command".to_string());
    }
    if let Some(parent) = svc.log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&svc.log_path)
        .map_err(|e| format!("open log {}: {}", svc.log_path.display(), e))?;
    let log_err = log_file
        .try_clone()
        .map_err(|e| format!("clone log fd: {}", e))?;

    let mut cmd = Command::new(&svc.unit.exec[0]);
    if svc.unit.exec.len() > 1 {
        cmd.args(&svc.unit.exec[1..]);
    }
    cmd.current_dir(&svc.unit.workdir);
    for (k, v) in &svc.unit.env {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));

    let child = cmd
        .spawn()
        .map_err(|e| format!("spawn '{}': {}", svc.unit.exec[0], e))?;
    Ok(child.id() as i32)
}

enum StartOutcome {
    Immediate(String),
    PendingOneshot { service_name: String, pid: i32 },
}

const MAX_PENDING_ONESHOTS: usize = 16;
const MAX_CONTROL_FRAME_BYTES: usize = 4096;
const CONTROL_REQUEST_DEADLINE: Duration = Duration::from_secs(2);
const MAX_CONTROL_CLIENTS_PER_PASS: usize = 8;
const CONTROL_DRAIN_BUDGET: Duration = Duration::from_millis(100);

struct PendingOneshot {
    service_name: String,
    pid: i32,
    writer: UnixStream,
}

/// Read a single newline-terminated control request bounded by both total byte
/// length (`max_bytes`) and an overall wall-clock deadline (`timeout`), so a
/// misbehaving or slow-drip client cannot stall PID 1's control/reaping loop or
/// grow memory without bound.
fn read_bounded_request_line(
    stream: &mut UnixStream,
    max_bytes: usize,
    timeout: Duration,
) -> Result<String, String> {
    use std::io::Read;
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::with_capacity(128);
    let mut byte = [0u8; 1];

    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err("control request timed out".to_string());
        }
        let remaining = deadline.saturating_duration_since(now);
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut byte) {
            Ok(0) => {
                if buf.is_empty() {
                    return Err("empty control request".to_string());
                }
                return Err("truncated control request missing trailing newline".to_string());
            }
            Ok(_) => {
                buf.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
                if buf.len() > max_bytes {
                    return Err(format!("control request exceeded {} byte limit", max_bytes));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err("control request timed out".to_string());
            }
            Err(e) => return Err(format!("control read failed: {}", e)),
        }
    }

    String::from_utf8(buf).map_err(|_| "control request is not valid UTF-8".to_string())
}

fn start_service_nonblocking(svc: &mut ManagedService) -> Result<StartOutcome, String> {
    if svc.state == ServiceState::Running {
        if let Some(pid) = svc.pid {
            if svc.unit.service_type == ServiceType::Oneshot {
                return Ok(StartOutcome::PendingOneshot {
                    service_name: svc.unit.name.clone(),
                    pid,
                });
            }
            return Ok(StartOutcome::Immediate(format!(
                "{} already running (pid {})",
                svc.unit.name, pid
            )));
        }
    }
    svc.manually_stopped = false;
    svc.next_restart_at = None;
    let pid = spawn_service_process(svc)?;
    svc.pid = Some(pid);
    svc.state = ServiceState::Running;
    println!(
        "[nilix-init] started service '{}' (pid={})",
        svc.unit.name, pid
    );

    if svc.unit.service_type == ServiceType::Oneshot {
        Ok(StartOutcome::PendingOneshot {
            service_name: svc.unit.name.clone(),
            pid,
        })
    } else {
        Ok(StartOutcome::Immediate(format!(
            "{} started (pid {})",
            svc.unit.name, pid
        )))
    }
}

fn finish_pending_oneshots_for_pid(pending: &mut Vec<PendingOneshot>, reaped_pid: i32, code: i32) {
    let mut remaining = Vec::with_capacity(pending.len());
    for mut waiter in pending.drain(..) {
        if waiter.pid == reaped_pid {
            let resp = if code == 0 {
                ControlResponse::ok(format!("{} exited 0", waiter.service_name), Vec::new())
            } else {
                ControlResponse::err(format!("{} failed (exit {})", waiter.service_name, code))
            };
            let _ = resp.write_to(&mut waiter.writer);
        } else {
            remaining.push(waiter);
        }
    }
    *pending = remaining;
}

fn fail_pending_oneshots_for_service(
    pending: &mut Vec<PendingOneshot>,
    service_name: &str,
    reason: &str,
) {
    let mut remaining = Vec::with_capacity(pending.len());
    for mut waiter in pending.drain(..) {
        if waiter.service_name == service_name {
            let _ = ControlResponse::err(format!("{} {}", waiter.service_name, reason))
                .write_to(&mut waiter.writer);
        } else {
            remaining.push(waiter);
        }
    }
    *pending = remaining;
}

struct BootSequencer {
    queue: std::collections::VecDeque<String>,
    waiting_oneshot: Option<String>,
}

fn schedule_restart_if_eligible(svc: &mut ManagedService, reason: &str, code: i32) -> bool {
    if svc.manually_stopped {
        return false;
    }
    let should_restart = match svc.unit.restart {
        RestartPolicy::No => false,
        RestartPolicy::OnFailure => code != 0,
        RestartPolicy::Always => svc.unit.service_type != ServiceType::Oneshot || code != 0,
    };
    if should_restart && svc.restarts < svc.unit.max_restarts {
        svc.restarts += 1;
        svc.state = ServiceState::Failed;
        let backoff_ms = 200u64 * (1u64 << svc.restarts.min(4));
        svc.next_restart_at = Some(Instant::now() + Duration::from_millis(backoff_ms));
        println!(
            "[nilix-init] service '{}' {}; scheduling restart {}/{}",
            svc.unit.name, reason, svc.restarts, svc.unit.max_restarts
        );
        true
    } else {
        false
    }
}

fn process_scheduled_restarts(
    order: &[String],
    services: &mut BTreeMap<String, ManagedService>,
    now: Instant,
) {
    for name in order {
        if let Some(svc) = services.get_mut(name) {
            if let Some(at) = svc.next_restart_at {
                if now >= at {
                    svc.next_restart_at = None;
                    if let Err(e) = start_service_nonblocking(svc) {
                        eprintln!("[nilix-init] restart '{}' failed: {}", name, e);
                        svc.state = ServiceState::Failed;
                        let _ = schedule_restart_if_eligible(svc, "failed to spawn on retry", 1);
                    }
                }
            }
        }
    }
}

fn is_oneshot_boot_pending(svc: &ManagedService) -> bool {
    svc.unit.service_type == ServiceType::Oneshot
        && !svc.manually_stopped
        && (svc.state == ServiceState::Running || svc.next_restart_at.is_some())
}

impl BootSequencer {
    fn new(order: &[String], services: &BTreeMap<String, ManagedService>) -> Self {
        let queue = order
            .iter()
            .filter(|name| services.get(*name).is_some_and(|s| s.unit.enabled))
            .cloned()
            .collect();
        Self {
            queue,
            waiting_oneshot: None,
        }
    }

    /// Advance enabled boot-time units in topological order without blocking
    /// PID 1's control/reaping/signal loop. Returns `true` once all enabled
    /// boot units have started and every boot-time oneshot has completed (or
    /// exhausted retries / been stopped).
    fn advance(&mut self, services: &mut BTreeMap<String, ManagedService>) -> bool {
        if let Some(ref waiting) = self.waiting_oneshot {
            if services.get(waiting).is_some_and(is_oneshot_boot_pending) {
                return false;
            }
            self.waiting_oneshot = None;
        }
        while let Some(name) = self.queue.pop_front() {
            if let Some(svc) = services.get_mut(&name) {
                if svc.manually_stopped {
                    continue;
                }
                if is_oneshot_boot_pending(svc) {
                    self.waiting_oneshot = Some(name);
                    return false;
                }
                if svc.state != ServiceState::Stopped {
                    continue;
                }
                match start_service_nonblocking(svc) {
                    Ok(StartOutcome::PendingOneshot { service_name, .. }) => {
                        self.waiting_oneshot = Some(service_name);
                        return false;
                    }
                    Ok(StartOutcome::Immediate(_)) => {}
                    Err(e) => {
                        eprintln!("[nilix-init] failed to start '{}': {}", name, e);
                        svc.state = ServiceState::Failed;
                        if schedule_restart_if_eligible(svc, "failed to spawn", 1)
                            && svc.unit.service_type == ServiceType::Oneshot
                        {
                            self.waiting_oneshot = Some(name);
                            return false;
                        }
                    }
                }
            }
        }
        true
    }
}

fn stop_service(svc: &mut ManagedService) -> Result<String, String> {
    svc.manually_stopped = true;
    svc.next_restart_at = None;
    let Some(pid) = svc.pid else {
        svc.state = ServiceState::Stopped;
        return Ok(format!("{} already stopped", svc.unit.name));
    };
    const ERRNO_ECHILD: i32 = 10;
    let _ = sys::send_signal(pid, SIGTERM);
    let term_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < term_deadline {
        match sys::waitpid_nohang(pid) {
            Ok(Some((_, outcome))) => {
                svc.pid = None;
                svc.last_exit = Some(outcome.exit_code());
                svc.state = ServiceState::Stopped;
                return Ok(format!("{} stopped", svc.unit.name));
            }
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(e) if e.raw_os_error() == Some(ERRNO_ECHILD) => {
                svc.pid = None;
                svc.state = ServiceState::Stopped;
                return Ok(format!("{} already exited", svc.unit.name));
            }
            Err(_) => break,
        }
    }
    let _ = sys::send_signal(pid, SIGKILL);
    let kill_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < kill_deadline {
        match sys::waitpid_nohang(pid) {
            Ok(Some((_, outcome))) => {
                svc.pid = None;
                svc.last_exit = Some(outcome.exit_code());
                svc.state = ServiceState::Stopped;
                return Ok(format!("{} killed", svc.unit.name));
            }
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Err(e) if e.raw_os_error() == Some(ERRNO_ECHILD) => {
                svc.pid = None;
                svc.state = ServiceState::Stopped;
                return Ok(format!("{} killed", svc.unit.name));
            }
            Err(e) => {
                return Err(format!(
                    "{} (pid {}) waitpid after SIGKILL failed: {}",
                    svc.unit.name, pid, e
                ));
            }
        }
    }
    Err(format!(
        "{} (pid {}) did not exit after SIGKILL",
        svc.unit.name, pid
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShutdownAction {
    None,
    PowerOff,
    Reboot,
}

fn handle_client(
    mut stream: UnixStream,
    services: &mut BTreeMap<String, ManagedService>,
    order: &[String],
    shutdown_action: &mut ShutdownAction,
    pending_oneshots: &mut Vec<PendingOneshot>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(CONTROL_REQUEST_DEADLINE));
    let mut writer = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let line = match read_bounded_request_line(
        &mut stream,
        MAX_CONTROL_FRAME_BYTES,
        CONTROL_REQUEST_DEADLINE,
    ) {
        Ok(l) => l,
        Err(e) => {
            if e.contains("limit") {
                let _ = ControlResponse::err(e).write_to(&mut writer);
            }
            return;
        }
    };

    let resp = match ControlRequest::parse_wire(&line) {
        Err(e) => ControlResponse::err(e),
        Ok(ControlRequest::Ping) => {
            ControlResponse::ok("PONG", vec![format!("pid={}", sys::pid())])
        }
        Ok(ControlRequest::List) => {
            let lines: Vec<String> = order
                .iter()
                .filter_map(|n| services.get(n))
                .map(ManagedService::summary_line)
                .collect();
            ControlResponse::ok(format!("{} service(s)", lines.len()), lines)
        }
        Ok(ControlRequest::Status(name)) => match services.get(&name) {
            Some(svc) => ControlResponse::ok(svc.state.as_str(), svc.detail_lines()),
            None => ControlResponse::err(format!("service '{}' not found", name)),
        },
        Ok(ControlRequest::Start(name)) => match services.get_mut(&name) {
            Some(svc) => {
                if svc.unit.service_type == ServiceType::Oneshot
                    && pending_oneshots.len() >= MAX_PENDING_ONESHOTS
                {
                    ControlResponse::err(format!(
                        "{} cannot queue start: too many pending oneshot waiters (limit {})",
                        name, MAX_PENDING_ONESHOTS
                    ))
                } else {
                    match start_service_nonblocking(svc) {
                        Ok(StartOutcome::Immediate(msg)) => ControlResponse::ok(msg, Vec::new()),
                        Ok(StartOutcome::PendingOneshot { service_name, pid }) => {
                            pending_oneshots.push(PendingOneshot {
                                service_name,
                                pid,
                                writer,
                            });
                            return;
                        }
                        Err(e) => ControlResponse::err(e),
                    }
                }
            }
            None => ControlResponse::err(format!("service '{}' not found", name)),
        },
        Ok(ControlRequest::Stop(name)) => match services.get_mut(&name) {
            Some(svc) => {
                fail_pending_oneshots_for_service(
                    pending_oneshots,
                    &name,
                    "stopped while starting",
                );
                match stop_service(svc) {
                    Ok(msg) => ControlResponse::ok(msg, Vec::new()),
                    Err(e) => ControlResponse::err(e),
                }
            }
            None => ControlResponse::err(format!("service '{}' not found", name)),
        },
        Ok(ControlRequest::Restart(name)) => match services.get_mut(&name) {
            Some(svc) => {
                fail_pending_oneshots_for_service(
                    pending_oneshots,
                    &name,
                    "restarted while starting",
                );
                if let Err(e) = stop_service(svc) {
                    ControlResponse::err(e)
                } else if svc.unit.service_type == ServiceType::Oneshot
                    && pending_oneshots.len() >= MAX_PENDING_ONESHOTS
                {
                    ControlResponse::err(format!(
                        "{} cannot queue restart: too many pending oneshot waiters (limit {})",
                        name, MAX_PENDING_ONESHOTS
                    ))
                } else {
                    match start_service_nonblocking(svc) {
                        Ok(StartOutcome::Immediate(msg)) => ControlResponse::ok(msg, Vec::new()),
                        Ok(StartOutcome::PendingOneshot { service_name, pid }) => {
                            pending_oneshots.push(PendingOneshot {
                                service_name,
                                pid,
                                writer,
                            });
                            return;
                        }
                        Err(e) => ControlResponse::err(e),
                    }
                }
            }
            None => ControlResponse::err(format!("service '{}' not found", name)),
        },
        Ok(ControlRequest::Shutdown) => {
            *shutdown_action = ShutdownAction::PowerOff;
            SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
            ControlResponse::ok("shutdown initiated", Vec::new())
        }
        Ok(ControlRequest::Reboot) => {
            *shutdown_action = ShutdownAction::Reboot;
            SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
            ControlResponse::ok("reboot initiated", Vec::new())
        }
    };

    let _ = resp.write_to(&mut writer);
}

fn parse_confirm_mode_is_manual(toml_text: &str) -> bool {
    for raw_line in toml_text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if let Some(rest) = line.strip_prefix("confirm_mode") {
            let rest = rest.trim_start();
            if let Some(val_str) = rest.strip_prefix('=') {
                let val = val_str.trim().trim_matches('"').trim_matches('\'');
                if val.eq_ignore_ascii_case("manual") {
                    return true;
                }
                if val.eq_ignore_ascii_case("auto") {
                    return false;
                }
            }
        }
    }
    false
}

fn should_auto_confirm_kernel_with_policy(cmdline: &str, manual_policy: bool) -> bool {
    let mut has_gen = false;
    let mut has_rollback = false;
    let mut cmdline_manual = false;
    for tok in cmdline.split_ascii_whitespace() {
        if tok == "root=live" || tok == "nilix.mode=recovery" || tok == "selftest=1" {
            return false;
        }
        if tok == "nilix.confirm=manual" {
            cmdline_manual = true;
        }
        if tok.starts_with("nilix.gen=") {
            has_gen = true;
        }
        if tok.starts_with("nilix.rollback_from=") {
            has_rollback = true;
        }
    }
    // Always record automatic rollback taint even under manual confirm policy.
    if has_rollback {
        return true;
    }
    if cmdline_manual || manual_policy {
        return false;
    }
    has_gen
}

#[cfg(test)]
fn should_auto_confirm_kernel(cmdline: &str) -> bool {
    should_auto_confirm_kernel_with_policy(cmdline, false)
}

fn maybe_spawn_kernel_boot_confirm() {
    let Ok(cmdline) = fs::read_to_string("/proc/cmdline") else {
        return;
    };
    let manual_policy = fs::read_to_string("/etc/nilix/kernel.toml")
        .or_else(|_| fs::read_to_string("/mnt/etc/nilix/kernel.toml"))
        .map(|raw| parse_confirm_mode_is_manual(&raw))
        .unwrap_or(false);
    if !should_auto_confirm_kernel_with_policy(&cmdline, manual_policy) {
        return;
    }
    if !Path::new("/var/lib/nilix/generations/index.json").is_file() {
        return;
    }
    let Some(ctl_bin) = [
        "/usr/bin/nilixctl",
        "/bin/nilixctl",
        "/mnt/usr/bin/nilixctl",
    ]
    .into_iter()
    .map(Path::new)
    .find(|p| p.is_file()) else {
        return;
    };
    match Command::new(ctl_bin)
        .args(["kernel", "confirm", "--auto"])
        .spawn()
    {
        Ok(child) => {
            println!(
                "[nilix-init] spawned boot health confirmation ({} kernel confirm --auto, pid={})",
                ctl_bin.display(),
                child.id()
            );
            // Reaped by the unified waitpid(-1) loop.
            core::mem::forget(child);
        }
        Err(e) => {
            eprintln!(
                "[nilix-init] failed spawning nilixctl kernel confirm --auto: {}",
                e
            );
        }
    }
}

fn find_shell(override_shell: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = override_shell {
        if p.exists() {
            return Some(p.to_path_buf());
        }
    }
    for candidate in [
        "/usr/bin/nilix-sh",
        "/bin/nilix-sh",
        "/bin/sh",
        "/mnt/usr/bin/nilix-sh",
        "/mnt/bin/busybox",
    ] {
        let p = Path::new(candidate);
        if p.exists() {
            return Some(p.to_path_buf());
        }
    }
    None
}

fn drain_control_clients(
    listener: &UnixListener,
    services: &mut BTreeMap<String, ManagedService>,
    order: &[String],
    shutdown_action: &mut ShutdownAction,
    pending_oneshots: &mut Vec<PendingOneshot>,
    max_clients: usize,
    budget: Duration,
) -> bool {
    let deadline = Instant::now() + budget;
    let mut handled = 0usize;
    while handled < max_clients && Instant::now() < deadline {
        match listener.accept() {
            Ok((stream, _)) => {
                handled += 1;
                handle_client(stream, services, order, shutdown_action, pending_oneshots);
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => return false,
            Err(_) => return false,
        }
    }
    true
}

fn parse_shebang(script: &Path) -> Option<(PathBuf, Option<String>)> {
    let raw = fs::read_to_string(script).ok()?;
    let first = raw.lines().next()?;
    let rest = first.strip_prefix("#!")?.trim();
    if rest.is_empty() {
        return None;
    }
    let mut parts = rest.splitn(2, char::is_whitespace);
    let interp = PathBuf::from(parts.next()?);
    let arg = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if interp.exists() {
        Some((interp, arg))
    } else {
        None
    }
}

const LOOP_SET_FD: u64 = 0x4C00;

extern "C" {
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    fn chroot(path: *const core::ffi::c_char) -> i32;
    fn chdir(path: *const core::ffi::c_char) -> i32;
}

fn detect_cmdline_live_desktop() -> bool {
    let Ok(etc_meta) = fs::symlink_metadata("/etc") else {
        return false;
    };
    if etc_meta.file_type().is_symlink() || !etc_meta.file_type().is_dir() {
        return false;
    }
    if Path::new("/etc/nilix-installed").exists() {
        return false;
    }
    let Ok(cmdline) = fs::read_to_string("/proc/cmdline") else {
        return false;
    };
    let mut is_live = false;
    let mut wants_live_desktop = false;
    for tok in cmdline.split_ascii_whitespace() {
        if tok == "root=live" {
            is_live = true;
        } else if matches!(
            tok,
            "nilix.live_desktop=1" | "nilix.live_desktop=true" | "nilix.live_desktop=yes"
        ) {
            wants_live_desktop = true;
        }
    }
    is_live && wants_live_desktop
}

fn try_spawn_live_desktop() -> Option<(Child, bool)> {
    // 1. Mount Live ISO9660 media containing `/live/desktop.sqfs` (SquashFS)
    //    or `/live/desktop.ext2` (Ext2 fallback).
    let iso_dir = Path::new("/run/live-iso");
    let _ = fs::create_dir_all(iso_dir);
    let mut mounted_live: Option<(&str, &str, &str)> = None;
    for dev in ["/dev/sr0", "/dev/sr1"] {
        if Path::new(dev).exists()
            && sys::mount_fs(dev, iso_dir, "iso9660", MS_RDONLY, None).is_ok()
        {
            if iso_dir.join("live/desktop.sqfs").is_file() {
                mounted_live = Some((dev, "live/desktop.sqfs", "squashfs"));
                break;
            }
            if iso_dir.join("live/desktop.ext2").is_file() {
                mounted_live = Some((dev, "live/desktop.ext2", "ext2"));
                break;
            }
            let _ = sys::umount_fs(iso_dir, 0);
        }
    }
    let (dev, img_rel, fs_type) = mounted_live?;
    println!(
        "[nilix-init] Live Desktop image found on {}:/{} ({}); mounting OverlayFS...",
        dev, img_rel, fs_type
    );

    // 2. Attach `/run/live-iso/<img_rel>` to `/dev/loop0` and mount RO squashfs/ext2
    let img_file = match OpenOptions::new().read(true).open(iso_dir.join(img_rel)) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("[nilix-init] failed opening {}: {}", img_rel, e);
            let _ = sys::umount_fs(iso_dir, 0);
            return None;
        }
    };
    let loop_file = match OpenOptions::new().read(true).write(true).open("/dev/loop0") {
        Ok(f) => f,
        Err(e) => {
            eprintln!("[nilix-init] failed opening /dev/loop0: {}", e);
            let _ = sys::umount_fs(iso_dir, 0);
            return None;
        }
    };
    if unsafe { ioctl(loop_file.as_raw_fd(), LOOP_SET_FD, img_file.as_raw_fd()) } != 0 {
        eprintln!(
            "[nilix-init] LOOP_SET_FD failed for {}: {}",
            img_rel,
            std::io::Error::last_os_error()
        );
        let _ = sys::umount_fs(iso_dir, 0);
        return None;
    }
    drop(loop_file);
    drop(img_file);

    let ro_dir = Path::new("/run/live-ro");
    let rw_dir = Path::new("/run/live-rw");
    let root_dir = Path::new("/run/live-root");
    let _ = fs::create_dir_all(ro_dir);
    let _ = fs::create_dir_all(rw_dir);
    let _ = fs::create_dir_all(root_dir);

    if let Err(e) = sys::mount_fs("/dev/loop0", ro_dir, fs_type, MS_RDONLY, None) {
        eprintln!(
            "[nilix-init] failed mounting live desktop {}: {}",
            fs_type, e
        );
        return None;
    }
    if let Err(e) = sys::mount_fs("tmpfs", rw_dir, "tmpfs", 0, Some("size=512M")) {
        eprintln!("[nilix-init] failed mounting live tmpfs upper: {}", e);
        return None;
    }
    let upper = rw_dir.join("upper");
    let work = rw_dir.join("work");
    let _ = fs::create_dir_all(&upper);
    let _ = fs::create_dir_all(&work);

    if let Err(e) = sys::mount_fs(
        "overlay",
        root_dir,
        "overlay",
        0,
        Some("lowerdir=/run/live-ro,upperdir=/run/live-rw/upper,workdir=/run/live-rw/work"),
    ) {
        eprintln!("[nilix-init] failed mounting live overlayfs: {}", e);
        return None;
    }

    // 3. Bind-mount live kernel virtual filesystems, /boot payloads, and ISO /run/live-iso
    for (src, dst_rel) in [
        ("/dev", "dev"),
        ("/dev/pts", "dev/pts"),
        ("/proc", "proc"),
        ("/sys", "sys"),
        ("/boot", "boot"),
        ("/run/live-iso", "run/live-iso"),
    ] {
        let dst = root_dir.join(dst_rel);
        let _ = fs::create_dir_all(&dst);
        if Path::new(src).exists() {
            let _ = sys::mount_fs(src, &dst, "", MS_BIND, None);
        }
    }
    let shm_dir = root_dir.join("dev/shm");
    let _ = fs::create_dir_all(&shm_dir);
    let _ = sys::mount_fs("tmpfs", &shm_dir, "tmpfs", 0, Some("size=512M"));
    let _ = fs::set_permissions(&shm_dir, fs::Permissions::from_mode(0o1777));

    // 4. Sync the latest musl `nilix-install` + musl loader into the Live Desktop overlay
    //    so clicking "Install Nilix OS" runs the native Wayland GUI installer.
    if Path::new("/sbin/nilix-install").is_file() {
        let _ = fs::create_dir_all(root_dir.join("sbin"));
        let _ = fs::copy("/sbin/nilix-install", root_dir.join("sbin/nilix-install"));
        let _ = fs::set_permissions(
            root_dir.join("sbin/nilix-install"),
            fs::Permissions::from_mode(0o755),
        );
    }
    if Path::new("/lib/ld-musl-x86_64.so.1").is_file() {
        let _ = fs::create_dir_all(root_dir.join("lib"));
        let _ = fs::copy(
            "/lib/ld-musl-x86_64.so.1",
            root_dir.join("lib/ld-musl-x86_64.so.1"),
        );
        let _ = fs::set_permissions(
            root_dir.join("lib/ld-musl-x86_64.so.1"),
            fs::Permissions::from_mode(0o755),
        );
    }

    let entry = if root_dir.join("usr/bin/start-live-desktop").is_file() {
        "/usr/bin/start-live-desktop"
    } else if root_dir.join("usr/bin/start-weston-nilix").is_file() {
        "/usr/bin/start-weston-nilix"
    } else {
        eprintln!("[nilix-init] no live desktop launcher found in /run/live-root");
        return None;
    };

    let mut cmd = Command::new(entry);
    cmd.env("HOME", "/root")
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
        .env("LIBMOUNT_FORCE_MOUNT2", "always");
    unsafe {
        cmd.pre_exec(|| {
            if chroot(c"/run/live-root".as_ptr()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if chdir(c"/".as_ptr()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    match cmd.spawn() {
        Ok(child) => {
            println!(
                "[nilix-init] launched Live Weston Desktop {} inside chroot (pid={})",
                entry,
                child.id()
            );
            Some((child, false))
        }
        Err(e) => {
            eprintln!(
                "[nilix-init] failed launching Live Desktop {}: {}",
                entry, e
            );
            None
        }
    }
}

fn detect_cmdline_installer_mode() -> Option<bool> {
    // Only auto-launch `nilix-install` from a booted Live ISO (`root=live`,
    // `/etc` is a real directory rather than a `/mnt/etc` symlink, not already
    // marked `/etc/nilix-installed`, and `/sbin/nilix-install` exists).
    let etc_meta = fs::symlink_metadata("/etc").ok()?;
    if etc_meta.file_type().is_symlink() || !etc_meta.file_type().is_dir() {
        return None;
    }
    if Path::new("/etc/nilix-installed").exists() || !Path::new("/sbin/nilix-install").is_file() {
        return None;
    }
    let cmdline = fs::read_to_string("/proc/cmdline").ok()?;
    let mut is_live = false;
    let mut has_install = false;
    let mut is_auto = false;
    for tok in cmdline.split_ascii_whitespace() {
        if tok == "root=live" {
            is_live = true;
        } else if let Some(val) = tok.strip_prefix("nilix.install=") {
            if !val.is_empty() {
                has_install = true;
            }
        } else if let Some(val) = tok.strip_prefix("nilix.auto=") {
            is_auto = matches!(val, "1" | "true" | "yes");
        }
    }
    if is_live && has_install {
        Some(is_auto)
    } else {
        None
    }
}

fn spawn_session_child(
    boot_script: Option<&Path>,
    shell_override: Option<&Path>,
    allow_cmdline_installer: bool,
) -> Option<(Child, bool)> {
    if let Some(script) = boot_script {
        if script.exists() {
            let (shell, interp_arg) = match (shell_override, parse_shebang(script)) {
                (None, Some((interp, arg))) => (interp, arg),
                _ => (find_shell(shell_override)?, None),
            };
            let mut cmd = Command::new(&shell);
            if let Some(arg) = interp_arg {
                cmd.arg(arg);
            } else if shell.file_name().and_then(|s| s.to_str()) == Some("busybox") {
                cmd.arg("sh");
            }
            cmd.arg(script);
            match cmd.spawn() {
                Ok(child) => {
                    println!(
                        "[nilix-init] launched boot script {} via {} (pid={})",
                        script.display(),
                        shell.display(),
                        child.id()
                    );
                    return Some((child, true));
                }
                Err(e) => {
                    eprintln!(
                        "[nilix-init] failed to launch boot script {}: {}",
                        script.display(),
                        e
                    );
                }
            }
        }
    }

    if allow_cmdline_installer && shell_override.is_none() {
        if detect_cmdline_live_desktop() {
            if let Some(child) = try_spawn_live_desktop() {
                return Some(child);
            }
        }
        if let Some(is_auto) = detect_cmdline_installer_mode() {
            let mut cmd = Command::new("/sbin/nilix-install");
            cmd.arg("--from-cmdline");
            match cmd.spawn() {
                Ok(child) => {
                    println!(
                        "[nilix-init] launched /sbin/nilix-install --from-cmdline (pid={}, auto={})",
                        child.id(),
                        is_auto
                    );
                    return Some((child, is_auto));
                }
                Err(e) => {
                    eprintln!(
                        "[nilix-init] failed to launch /sbin/nilix-install --from-cmdline: {}",
                        e
                    );
                }
            }
        }
    }

    let shell = find_shell(shell_override)?;
    let mut cmd = Command::new(&shell);
    if shell.file_name().and_then(|s| s.to_str()) == Some("busybox") {
        cmd.arg("sh").arg("-i");
    }
    match cmd.spawn() {
        Ok(child) => {
            println!(
                "[nilix-init] launched interactive shell {} (pid={})",
                shell.display(),
                child.id()
            );
            Some((child, false))
        }
        Err(e) => {
            eprintln!(
                "[nilix-init] failed to launch shell {}: {}",
                shell.display(),
                e
            );
            None
        }
    }
}

fn on_child_reaped(
    reaped_pid: i32,
    outcome: WaitOutcome,
    services: &mut BTreeMap<String, ManagedService>,
    pending_oneshots: &mut Vec<PendingOneshot>,
) {
    let code = outcome.exit_code();
    finish_pending_oneshots_for_pid(pending_oneshots, reaped_pid, code);
    for svc in services.values_mut() {
        if svc.pid == Some(reaped_pid) {
            svc.pid = None;
            svc.last_exit = Some(code);
            if svc.manually_stopped {
                svc.state = ServiceState::Stopped;
            } else if svc.unit.service_type == ServiceType::Oneshot && code == 0 {
                svc.state = ServiceState::Exited;
                println!(
                    "[nilix-init] oneshot '{}' completed (exit=0)",
                    svc.unit.name
                );
            } else if !schedule_restart_if_eligible(svc, &format!("exited ({})", code), code) {
                svc.state = if code == 0 {
                    ServiceState::Exited
                } else {
                    if svc.unit.service_type == ServiceType::Oneshot {
                        eprintln!(
                            "[nilix-init] oneshot '{}' failed (exit={})",
                            svc.unit.name, code
                        );
                    }
                    ServiceState::Failed
                };
            }
            return;
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cfg = match InitConfig::from_args(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[nilix-init] error: {}", e);
            std::process::exit(2);
        }
    };

    println!("[nilix-init] starting (pid={})", sys::pid());

    if cfg.do_fhs_links {
        setup_fhs_from_mnt();
    }
    if cfg.do_mounts {
        mount_early_filesystems();
    }
    configure_hostname_and_env();

    // Support `nilix.mode=recovery` on `/proc/cmdline`: start an interactive
    // recovery shell AFTER static `nilix-init` has established `/lib` and `/usr`
    // symlinks so dynamic PIE `/usr/bin/nilix-sh` can load `/lib/ld-musl-x86_64.so.1`.
    if let Ok(cmdline) = fs::read_to_string("/proc/cmdline") {
        if cmdline
            .split_whitespace()
            .any(|tok| tok == "nilix.mode=recovery" || tok == "single")
        {
            println!("[nilix-init] entering recovery shell (/usr/bin/nilix-sh)");
            let status = std::process::Command::new("/usr/bin/nilix-sh").status();
            let code = status.ok().and_then(|s| s.code()).unwrap_or(0);
            if cfg.do_reboot_syscall && sys::pid() == 1 {
                sys::sync_all();
                let _ = sys::sys_reboot(LINUX_REBOOT_CMD_POWER_OFF);
            }
            std::process::exit(code);
        }
    }

    install_signal_handlers();

    // Ensure runtime directories exist.
    if let Some(parent) = cfg.socket_path.parent() {
        ensure_dir(parent);
    }
    ensure_dir(&cfg.log_dir);

    // Load and start service units.
    let units = match load_units_from_dir(&cfg.services_dir) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("[nilix-init] service load error: {}", e);
            Vec::new()
        }
    };

    let mut order: Vec<String> = Vec::with_capacity(units.len());
    let mut services: BTreeMap<String, ManagedService> = BTreeMap::new();
    for unit in units {
        order.push(unit.name.clone());
        services.insert(unit.name.clone(), ManagedService::new(unit, &cfg.log_dir));
    }

    // Bind AF_UNIX control socket BEFORE starting any enabled boot units so
    // boot-time oneshots can query PID 1 via `nilixctl` without deadlocking.
    let _ = fs::remove_file(&cfg.socket_path);
    let listener = match UnixListener::bind(&cfg.socket_path) {
        Ok(l) => {
            let _ = l.set_nonblocking(true);
            println!(
                "[nilix-init] control socket ready at {}",
                cfg.socket_path.display()
            );
            Some(l)
        }
        Err(e) => {
            eprintln!(
                "[nilix-init] warn: failed to bind {}: {}",
                cfg.socket_path.display(),
                e
            );
            None
        }
    };

    // Determine optional boot script (/etc/nilix/boot-script.sh or --script).
    let effective_script = cfg.boot_script.clone().or_else(|| {
        let default = PathBuf::from("/etc/nilix/boot-script.sh");
        if default.exists() {
            Some(default)
        } else {
            None
        }
    });

    let mut boot_seq = BootSequencer::new(&order, &services);
    let mut boot_ready = false;
    let mut session_child: Option<(i32, bool)> = None;
    let mut final_exit_code = 0i32;

    let mut shutdown_action = ShutdownAction::None;
    let mut pending_oneshots: Vec<PendingOneshot> = Vec::new();

    while !SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
        // 0. Advance boot-time unit startup in topological order without
        // blocking control requests, child reaping, or shutdown signals.
        if !boot_ready && boot_seq.advance(&mut services) {
            boot_ready = true;
            println!("NILIX-INIT-READY");
            if sys::pid() == 1 {
                maybe_spawn_kernel_boot_confirm();
            }
            if effective_script.is_some() || cfg.shell_path.is_some() || sys::pid() == 1 {
                if let Some((child, is_script)) = spawn_session_child(
                    effective_script.as_deref(),
                    cfg.shell_path.as_deref(),
                    sys::pid() == 1,
                ) {
                    let pid = child.id() as i32;
                    // Drop the Child handle without waiting; our unified waitpid(-1) loop reaps it.
                    core::mem::forget(child);
                    session_child = Some((pid, is_script));
                }
            }
        }
        // 1. Drain a bounded batch of control socket connections per pass so
        // continuous client traffic cannot starve child reaping or restarts.
        let hit_client_budget = if let Some(ref l) = listener {
            drain_control_clients(
                l,
                &mut services,
                &order,
                &mut shutdown_action,
                &mut pending_oneshots,
                MAX_CONTROL_CLIENTS_PER_PASS,
                CONTROL_DRAIN_BUDGET,
            )
        } else {
            false
        };

        // 2. Reap any exited children (supervised services, session child, or orphans).
        for (reaped_pid, outcome) in exited_children() {
            if let Some((spid, is_script)) = session_child {
                if reaped_pid == spid {
                    let code = outcome.exit_code();
                    session_child = None;
                    if is_script {
                        println!("[nilix-init] boot script exited with code {}", code);
                        final_exit_code = code;
                        SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
                        break;
                    } else if !SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
                        // Respawn interactive shell unless shutting down.
                        if let Some((child, false)) =
                            spawn_session_child(None, cfg.shell_path.as_deref(), false)
                        {
                            let pid = child.id() as i32;
                            core::mem::forget(child);
                            session_child = Some((pid, false));
                        } else {
                            SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                    continue;
                }
            }
            on_child_reaped(reaped_pid, outcome, &mut services, &mut pending_oneshots);
        }

        // 3. Process scheduled service restarts.
        process_scheduled_restarts(&order, &mut services, Instant::now());

        if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
            break;
        }
        if !hit_client_budget {
            thread::sleep(Duration::from_millis(20));
        }
    }

    for mut waiter in pending_oneshots.drain(..) {
        let _ = ControlResponse::err("init shutting down").write_to(&mut waiter.writer);
    }

    // Orderly shutdown: stop all services in reverse dependency order.
    println!("[nilix-init] shutting down services...");
    for name in order.iter().rev() {
        if let Some(svc) = services.get_mut(name) {
            let _ = stop_service(svc);
        }
    }
    let _ = fs::remove_file(&cfg.socket_path);
    sys::sync_all();
    println!("NILIX-INIT-SHUTDOWN-OK");

    if cfg.do_reboot_syscall {
        match shutdown_action {
            ShutdownAction::Reboot => {
                let _ = sys::sys_reboot(LINUX_REBOOT_CMD_RESTART);
            }
            ShutdownAction::PowerOff => {
                let _ = sys::sys_reboot(LINUX_REBOOT_CMD_POWER_OFF);
            }
            ShutdownAction::None => {}
        }
    }

    std::process::exit(final_exit_code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    #[test]
    fn test_reap_without_sigchld_delivery() {
        // Isolate process-wide signal dispositions and waitpid(-1) from parallel tests.
        const PROBE: &str = "NILIX_INIT_REAP_PROBE";
        const PASSED: i32 = 42;
        if env::var(PROBE) != Ok(sys::ppid().to_string()) {
            let mut probe = Command::new(env::current_exe().unwrap());
            probe
                .args([
                    "--exact",
                    "tests::test_reap_without_sigchld_delivery",
                    "--nocapture",
                ])
                .env(PROBE, sys::pid().to_string());
            // SAFETY: Only async-signal-safe operations run between fork and exec.
            // Block before exec so every thread in the probe inherits the mask.
            unsafe {
                probe.pre_exec(|| {
                    let mut mask = std::mem::zeroed();
                    if libc::sigemptyset(&mut mask) != 0
                        || libc::sigaddset(&mut mask, libc::SIGCHLD) != 0
                        || libc::sigprocmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            // A stale test filter must not silently pass by running zero tests.
            assert_eq!(probe.status().unwrap().code(), Some(PASSED));
            return;
        }

        // Bound the probe even if the nonblocking poll regresses to a blocking wait.
        thread::spawn(|| {
            thread::sleep(Duration::from_secs(10));
            std::process::exit(1);
        });
        // SAFETY: Both queries write to local storage without changing signal state.
        unsafe {
            let mut mask = std::mem::zeroed();
            assert_eq!(
                libc::sigprocmask(libc::SIG_BLOCK, std::ptr::null(), &mut mask),
                0
            );
            assert_eq!(libc::sigismember(&mask, libc::SIGCHLD), 1);
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            install_signal_handlers();
            // SAFETY: A zeroed sigaction is valid on Linux. The null input only
            // queries the handler installed by init, leaving it in place.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            assert_eq!(
                unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut action) },
                0
            );
            assert_eq!(action.sa_sigaction, handle_sigchld as *const () as usize);
            assert_ne!(action.sa_flags & libc::SA_RESTART, 0);
        }

        // Keep the child alive until after the first poll, then release it with EOF.
        let mut child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        assert_eq!(exited_children().next(), None);
        drop(child.stdin.take());
        let (reaped, outcome) = loop {
            if let Some(exit) = exited_children().next() {
                break exit;
            }
            thread::sleep(Duration::from_millis(5));
        };
        assert_eq!((reaped, outcome), (pid, WaitOutcome::Exited(0)));
        assert_eq!(
            sys::waitpid_nohang(pid).unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );

        let unit = ServiceUnit::parse(
            "name = clean\ntype = simple\nrestart = on-failure\nexec = /bin/cat",
            "clean",
        )
        .unwrap();
        let mut svc = ManagedService::new(unit, &env::temp_dir());
        svc.pid = Some(pid);
        svc.state = ServiceState::Running;
        let mut services = BTreeMap::from([("clean".into(), svc)]);
        on_child_reaped(reaped, outcome, &mut services, &mut Vec::new());
        let svc = &services["clean"];
        assert_eq!(svc.state, ServiceState::Exited);
        assert_eq!(svc.pid, None);
        assert_eq!(svc.last_exit, Some(0));
        assert_eq!(svc.next_restart_at, None);
        std::process::exit(PASSED);
    }

    #[test]
    fn test_failed_oneshot_returns_err() {
        let log_dir = env::temp_dir().join(format!("nilix-init-test-{}", sys::pid()));
        let _ = fs::create_dir_all(&log_dir);
        let unit = ServiceUnit::parse(
            "name = bad\ntype = oneshot\nexec = /bin/sh -c 'exit 7'",
            "bad",
        )
        .unwrap();
        let mut services = BTreeMap::new();
        services.insert("bad".into(), ManagedService::new(unit, &log_dir));
        let mut pending = Vec::new();
        let pid = match start_service_nonblocking(services.get_mut("bad").unwrap()).unwrap() {
            StartOutcome::PendingOneshot { pid, .. } => pid,
            StartOutcome::Immediate(m) => panic!("expected pending oneshot, got {}", m),
        };
        let (reaped, outcome) = sys::waitpid_blocking(pid).unwrap();
        on_child_reaped(reaped, outcome, &mut services, &mut pending);
        let svc = &services["bad"];
        assert_eq!(svc.state, ServiceState::Failed);
        assert_eq!(svc.last_exit, Some(7));
        let _ = fs::remove_dir_all(&log_dir);
    }

    #[test]
    fn test_boot_sequencer_keeps_control_socket_responsive_and_preserves_order() {
        use std::io::Write;
        let dir = env::temp_dir().join(format!("nilix-init-bootseq-test-{}", sys::pid()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("init.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        listener.set_nonblocking(true).unwrap();

        let u1 = ServiceUnit::parse(
            "name = first\ntype = oneshot\nenabled = true\nexec = /bin/sh -c 'sleep 0.2; exit 0'",
            "first",
        )
        .unwrap();
        let u2 = ServiceUnit::parse(
            "name = second\ntype = simple\nenabled = true\nafter = first\nexec = /bin/sh -c 'sleep 10'",
            "second",
        )
        .unwrap();
        let order = vec!["first".to_string(), "second".to_string()];
        let mut services = BTreeMap::new();
        services.insert("first".into(), ManagedService::new(u1, &dir));
        services.insert("second".into(), ManagedService::new(u2, &dir));
        let mut boot_seq = BootSequencer::new(&order, &services);
        let mut shutdown_action = ShutdownAction::None;
        let mut pending = Vec::new();

        // First advance starts `first` (oneshot) and MUST NOT start `second` yet.
        assert!(!boot_seq.advance(&mut services));
        assert_eq!(services["first"].state, ServiceState::Running);
        assert_eq!(services["second"].state, ServiceState::Stopped);

        // Control socket responds to PING immediately while boot-time oneshot runs.
        let sock_clone = sock.clone();
        let ping_handle = thread::spawn(move || {
            let mut s = UnixStream::connect(&sock_clone).unwrap();
            s.write_all(b"PING\n").unwrap();
            s.flush().unwrap();
            let mut r = BufReader::new(s);
            ControlResponse::read_from(&mut r).unwrap()
        });

        let mut boot_done = false;
        let deadline = Instant::now() + Duration::from_secs(3);
        while !boot_done && Instant::now() < deadline {
            let _ = drain_control_clients(
                &listener,
                &mut services,
                &order,
                &mut shutdown_action,
                &mut pending,
                MAX_CONTROL_CLIENTS_PER_PASS,
                CONTROL_DRAIN_BUDGET,
            );
            if let Some(pid) = services["first"].pid {
                if let Ok(Some((reaped, outcome))) = sys::waitpid_nohang(pid) {
                    on_child_reaped(reaped, outcome, &mut services, &mut pending);
                }
            }
            boot_done = boot_seq.advance(&mut services);
            thread::sleep(Duration::from_millis(10));
        }

        let ping_resp = ping_handle.join().unwrap();
        assert!(ping_resp.ok);
        assert!(boot_done);
        assert_eq!(services["first"].state, ServiceState::Exited);
        assert_eq!(services["second"].state, ServiceState::Running);

        let _ = stop_service(services.get_mut("second").unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_boot_queue_honors_pre_controls_missing_workdir_and_oneshot_restart_policy() {
        let dir = env::temp_dir().join(format!("nilix-init-r12-test-{}", sys::pid()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Missing configured workdir MUST fail start instead of falling back to PID 1 cwd.
        let bad_wd_unit = ServiceUnit::parse(
            "name = badwd\ntype = simple\nworkdir = /__nilix_missing_workdir__\nexec = /bin/true",
            "badwd",
        )
        .unwrap();
        let mut bad_wd_svc = ManagedService::new(bad_wd_unit, &dir);
        assert!(
            start_service_nonblocking(&mut bad_wd_svc).is_err(),
            "missing workdir must fail service start"
        );

        // 2. Failed oneshot with `restart = on-failure` and `max_restarts = 2` schedules retry.
        let retry_unit = ServiceUnit::parse(
            "name = flaky\ntype = oneshot\nrestart = on-failure\nmax_restarts = 2\nexec = /bin/sh -c 'exit 3'",
            "flaky",
        )
        .unwrap();
        let mut services = BTreeMap::new();
        services.insert("flaky".into(), ManagedService::new(retry_unit, &dir));
        let mut pending = Vec::new();
        let pid = match start_service_nonblocking(services.get_mut("flaky").unwrap()).unwrap() {
            StartOutcome::PendingOneshot { pid, .. } => pid,
            StartOutcome::Immediate(_) => panic!("expected oneshot"),
        };
        let (reaped, outcome) = sys::waitpid_blocking(pid).unwrap();
        on_child_reaped(reaped, outcome, &mut services, &mut pending);
        assert_eq!(services["flaky"].state, ServiceState::Failed);
        assert_eq!(services["flaky"].restarts, 1);
        assert!(
            services["flaky"].next_restart_at.is_some(),
            "failed oneshot with restart=on-failure must schedule retry"
        );
        // BootSequencer must keep waiting while `flaky` has a pending retry.
        let mut retry_boot = BootSequencer {
            queue: std::collections::VecDeque::from(vec!["flaky".to_string()]),
            waiting_oneshot: None,
        };
        assert!(
            !retry_boot.advance(&mut services),
            "pending oneshot retry must block boot readiness and dependants"
        );
        // Simulate a transient spawn failure during retry (missing exec binary):
        // restart budget must continue counting down and keep boot waiting until exhausted.
        services.get_mut("flaky").unwrap().unit.exec = vec!["/__nilix_transient_missing__".into()];
        let due_now = Instant::now();
        services.get_mut("flaky").unwrap().next_restart_at = Some(due_now);
        process_scheduled_restarts(&["flaky".to_string()], &mut services, due_now);
        assert_eq!(services["flaky"].restarts, 2);
        assert!(
            services["flaky"].next_restart_at.is_some(),
            "spawn failure with remaining budget must schedule next retry"
        );
        assert!(!retry_boot.advance(&mut services));
        // Next spawn failure exhausts max_restarts=2 -> no further retry, boot unblocks.
        let due_again = Instant::now();
        services.get_mut("flaky").unwrap().next_restart_at = Some(due_again);
        process_scheduled_restarts(&["flaky".to_string()], &mut services, due_again);
        assert_eq!(services["flaky"].restarts, 2);
        assert!(services["flaky"].next_restart_at.is_none());
        assert!(retry_boot.advance(&mut services));

        // 3. Boot queue honors `stop` received before a unit's turn AND waits for
        // a later oneshot that was started early via control socket.
        let u_stop = ServiceUnit::parse(
            "name = skipme\ntype = simple\nenabled = true\nexec = /bin/sh -c 'sleep 10'",
            "skipme",
        )
        .unwrap();
        let u_early = ServiceUnit::parse(
            "name = early\ntype = oneshot\nenabled = true\nexec = /bin/sh -c 'sleep 0.15; exit 0'",
            "early",
        )
        .unwrap();
        let u_after = ServiceUnit::parse(
            "name = after_early\ntype = simple\nenabled = true\nafter = early\nexec = /bin/sh -c 'sleep 10'",
            "after_early",
        )
        .unwrap();
        let order = vec!["skipme".into(), "early".into(), "after_early".into()];
        let mut boot_svcs = BTreeMap::new();
        boot_svcs.insert("skipme".into(), ManagedService::new(u_stop, &dir));
        boot_svcs.insert("early".into(), ManagedService::new(u_early, &dir));
        boot_svcs.insert("after_early".into(), ManagedService::new(u_after, &dir));
        let mut boot_seq = BootSequencer::new(&order, &boot_svcs);

        // Operator stops `skipme` and starts `early` before boot_seq reaches them.
        let _ = stop_service(boot_svcs.get_mut("skipme").unwrap());
        let early_pid =
            match start_service_nonblocking(boot_svcs.get_mut("early").unwrap()).unwrap() {
                StartOutcome::PendingOneshot { pid, .. } => pid,
                StartOutcome::Immediate(_) => panic!("expected oneshot"),
            };

        // Advance must skip `skipme` (honoring manually_stopped) and wait for `early`
        // BEFORE starting `after_early`!
        assert!(!boot_seq.advance(&mut boot_svcs));
        assert_eq!(boot_svcs["skipme"].state, ServiceState::Stopped);
        assert!(boot_svcs["skipme"].manually_stopped);
        assert_eq!(boot_svcs["after_early"].state, ServiceState::Stopped);

        // Once `early` exits, advance starts `after_early` and finishes boot.
        let (reaped, outcome) = sys::waitpid_blocking(early_pid).unwrap();
        on_child_reaped(reaped, outcome, &mut boot_svcs, &mut pending);
        assert!(boot_seq.advance(&mut boot_svcs));
        assert_eq!(boot_svcs["skipme"].state, ServiceState::Stopped);
        assert_eq!(boot_svcs["early"].state, ServiceState::Exited);
        assert_eq!(boot_svcs["after_early"].state, ServiceState::Running);

        let _ = stop_service(boot_svcs.get_mut("after_early").unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_oneshot_start_keeps_control_loop_responsive() {
        use std::io::Write;
        let dir = env::temp_dir().join(format!("nilix-init-async-test-{}", sys::pid()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("init.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        listener.set_nonblocking(true).unwrap();

        let unit = ServiceUnit::parse(
            "name = slow\ntype = oneshot\nexec = /bin/sh -c 'sleep 0.3; exit 0'",
            "slow",
        )
        .unwrap();
        let mut services = BTreeMap::new();
        services.insert("slow".to_string(), ManagedService::new(unit, &dir));
        let order = vec!["slow".to_string()];
        let mut shutdown = ShutdownAction::None;
        let mut pending = Vec::new();

        // Client 1 requests `START slow` in a background thread.
        let sock_c1 = sock.clone();
        let c1 = thread::spawn(move || {
            let mut s = UnixStream::connect(&sock_c1).unwrap();
            s.write_all(b"START slow\n").unwrap();
            let mut r = BufReader::new(s);
            ControlResponse::read_from(&mut r).unwrap()
        });

        // Wait until the server accepts Client 1 and puts the oneshot in `pending`.
        let deadline = Instant::now() + Duration::from_secs(2);
        while pending.is_empty() && Instant::now() < deadline {
            if let Ok((stream, _)) = listener.accept() {
                handle_client(stream, &mut services, &order, &mut shutdown, &mut pending);
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
        assert_eq!(
            pending.len(),
            1,
            "oneshot start must not block handle_client"
        );

        // While the oneshot is still running, Client 2 must immediately receive a PING reply.
        let sock_c2 = sock.clone();
        let c2 = thread::spawn(move || {
            let mut s = UnixStream::connect(&sock_c2).unwrap();
            s.write_all(b"PING\n").unwrap();
            let mut r = BufReader::new(s);
            ControlResponse::read_from(&mut r).unwrap()
        });

        let mut c2_handled = false;
        while (!pending.is_empty() || !c2_handled) && Instant::now() < deadline {
            while let Ok((stream, _)) = listener.accept() {
                handle_client(stream, &mut services, &order, &mut shutdown, &mut pending);
                c2_handled = true;
            }
            if let Some(svc_pid) = services["slow"].pid {
                if let Ok(Some((pid, outcome))) = sys::waitpid_nohang(svc_pid) {
                    on_child_reaped(pid, outcome, &mut services, &mut pending);
                }
            }
            thread::sleep(Duration::from_millis(10));
        }

        let ping_resp = c2.join().unwrap();
        assert!(ping_resp.ok, "PING must succeed while oneshot runs");
        assert_eq!(ping_resp.summary, "PONG");

        let start_resp = c1.join().unwrap();
        assert!(start_resp.ok, "oneshot START must succeed once child exits");
        assert_eq!(services["slow"].state, ServiceState::Exited);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_pending_oneshot_waiters_are_bounded() {
        use std::io::Write;
        let dir = env::temp_dir().join(format!("nilix-init-cap-test-{}", sys::pid()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("init.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        listener.set_nonblocking(true).unwrap();

        let unit = ServiceUnit::parse(
            "name = slow\ntype = oneshot\nexec = /bin/sh -c 'sleep 0.3; exit 0'",
            "slow",
        )
        .unwrap();
        let mut services = BTreeMap::new();
        services.insert("slow".to_string(), ManagedService::new(unit, &dir));
        let order = vec!["slow".to_string()];
        let mut shutdown = ShutdownAction::None;
        let mut pending = Vec::new();

        let total = MAX_PENDING_ONESHOTS + 3;
        let mut handles = Vec::with_capacity(total);
        for _ in 0..total {
            let s_path = sock.clone();
            handles.push(thread::spawn(move || {
                let mut s = UnixStream::connect(&s_path).unwrap();
                s.write_all(b"START slow\n").unwrap();
                let mut r = BufReader::new(s);
                ControlResponse::read_from(&mut r).unwrap()
            }));
        }

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut accepted = 0usize;
        while (accepted < total || !pending.is_empty()) && Instant::now() < deadline {
            while let Ok((stream, _)) = listener.accept() {
                accepted += 1;
                handle_client(stream, &mut services, &order, &mut shutdown, &mut pending);
                assert!(
                    pending.len() <= MAX_PENDING_ONESHOTS,
                    "pending waiters exceeded cap: {}",
                    pending.len()
                );
            }
            if let Some(svc_pid) = services["slow"].pid {
                if let Ok(Some((pid, outcome))) = sys::waitpid_nohang(svc_pid) {
                    on_child_reaped(pid, outcome, &mut services, &mut pending);
                }
            }
            thread::sleep(Duration::from_millis(10));
        }

        let responses: Vec<ControlResponse> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        let rejected = responses.iter().filter(|r| !r.ok).count();
        assert!(
            rejected >= 3,
            "excess oneshot waiters beyond cap must be rejected promptly (rejected={})",
            rejected
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_stop_service_confirms_exit_after_sigkill() {
        let log_dir = env::temp_dir().join(format!("nilix-init-kill-test-{}", sys::pid()));
        let _ = fs::remove_dir_all(&log_dir);
        fs::create_dir_all(&log_dir).unwrap();
        let unit = ServiceUnit::parse(
            "name = stubborn\ntype = simple\nexec = /bin/sh -c 'trap \"\" TERM; sleep 30'",
            "stubborn",
        )
        .unwrap();
        let mut svc = ManagedService::new(unit, &log_dir);
        assert!(start_service_nonblocking(&mut svc).is_ok());
        // Give the shell a moment to install its SIGTERM trap.
        thread::sleep(Duration::from_millis(100));
        let pid = svc.pid.expect("running pid");
        let res = stop_service(&mut svc).expect("stop_service must confirm SIGKILL exit");
        assert!(res.contains("killed"), "expected killed, got: {}", res);
        assert_eq!(svc.pid, None);
        assert_eq!(svc.state, ServiceState::Stopped);
        assert_eq!(svc.last_exit, Some(137));
        // Confirm child was actually reaped (not left behind as zombie or live).
        assert!(sys::send_signal(pid, 0).is_err());
        let _ = fs::remove_dir_all(&log_dir);
    }

    #[test]
    fn test_read_bounded_request_line_enforces_size_and_total_deadline() {
        use std::io::Write;
        // 1. Oversized frame without newline is rejected promptly.
        let (mut srv1, mut cli1) = UnixStream::pair().unwrap();
        let writer1 = thread::spawn(move || {
            let _ = cli1.write_all(&[b'A'; 128]);
        });
        let err1 = read_bounded_request_line(&mut srv1, 64, Duration::from_secs(1)).unwrap_err();
        assert!(
            err1.contains("limit"),
            "expected limit error, got: {}",
            err1
        );
        let _ = writer1.join();

        // 2. Slow-drip client sending 1 byte every 60ms must fail within total 200ms deadline.
        let (mut srv2, mut cli2) = UnixStream::pair().unwrap();
        let writer2 = thread::spawn(move || {
            for _ in 0..10 {
                if cli2.write_all(b"x").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(60));
            }
        });
        let start = Instant::now();
        let err2 =
            read_bounded_request_line(&mut srv2, 1024, Duration::from_millis(200)).unwrap_err();
        let elapsed = start.elapsed();
        assert!(
            err2.contains("timed out"),
            "expected timeout, got: {}",
            err2
        );
        assert!(
            elapsed < Duration::from_millis(450),
            "total deadline exceeded: {:?}",
            elapsed
        );
        drop(srv2);
        let _ = writer2.join();

        // 3. Truncated request reaching EOF before '\n' must be rejected, never dispatched.
        let (mut srv3, mut cli3) = UnixStream::pair().unwrap();
        cli3.write_all(b"STOP heart").unwrap();
        drop(cli3);
        let err3 = read_bounded_request_line(&mut srv3, 1024, Duration::from_secs(1)).unwrap_err();
        assert!(
            err3.contains("truncated") || err3.contains("newline"),
            "expected truncated newline error, got: {}",
            err3
        );
    }

    #[test]
    fn test_drain_control_clients_respects_per_pass_limit() {
        use std::io::{BufReader, Write};
        let dir = env::temp_dir().join(format!("nilix-init-drain-test-{}", sys::pid()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("init.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        listener.set_nonblocking(true).unwrap();

        let mut services = BTreeMap::new();
        let order = Vec::new();
        let mut shutdown_action = ShutdownAction::None;
        let mut pending = Vec::new();

        // Queue 5 clients while setting max_clients=2 so supervision runs between batches.
        let mut clients = Vec::new();
        for _ in 0..5 {
            let mut s = UnixStream::connect(&sock).unwrap();
            s.write_all(b"PING\n").unwrap();
            s.flush().unwrap();
            clients.push(s);
        }

        let hit1 = drain_control_clients(
            &listener,
            &mut services,
            &order,
            &mut shutdown_action,
            &mut pending,
            2,
            Duration::from_secs(1),
        );
        assert!(hit1, "first pass must stop at per-pass client limit");

        // Drain the remaining 3 across subsequent passes.
        let hit2 = drain_control_clients(
            &listener,
            &mut services,
            &order,
            &mut shutdown_action,
            &mut pending,
            2,
            Duration::from_secs(1),
        );
        assert!(hit2);
        let hit3 = drain_control_clients(
            &listener,
            &mut services,
            &order,
            &mut shutdown_action,
            &mut pending,
            2,
            Duration::from_secs(1),
        );
        assert!(
            !hit3,
            "final pass should drain remaining client and hit WouldBlock"
        );

        for s in clients {
            let mut reader = BufReader::new(s);
            let resp = ControlResponse::read_from(&mut reader).unwrap();
            assert!(resp.ok);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_parse_shebang_prefers_declared_interpreter() {
        let dir = env::temp_dir().join(format!("nilix-init-shebang-test-{}", sys::pid()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let sh_script = dir.join("with_sh.sh");
        fs::write(&sh_script, "#!/bin/sh -e\necho ok\n").unwrap();
        assert_eq!(
            parse_shebang(&sh_script),
            Some((PathBuf::from("/bin/sh"), Some("-e".to_string())))
        );

        let missing_interp = dir.join("missing.sh");
        fs::write(&missing_interp, "#!/no/such/interpreter\necho ok\n").unwrap();
        assert_eq!(parse_shebang(&missing_interp), None);

        let plain = dir.join("plain.sh");
        fs::write(&plain, "echo no shebang\n").unwrap();
        assert_eq!(parse_shebang(&plain), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_should_auto_confirm_kernel_cmdline_rules() {
        assert!(should_auto_confirm_kernel(
            "console=ttyS0 selftest=0 root=PARTUUID=abc nilix.gen=g0002"
        ));
        assert!(should_auto_confirm_kernel(
            "console=ttyS0 root=PARTUUID=abc nilix.gen=g0001 nilix.rollback_from=g0002"
        ));
        assert!(!should_auto_confirm_kernel(
            "console=ttyS0 root=live nilix.gen=g0001"
        ));
        assert!(!should_auto_confirm_kernel(
            "console=ttyS0 nilix.mode=recovery nilix.gen=g0001"
        ));
        assert!(!should_auto_confirm_kernel(
            "console=ttyS0 nilix.confirm=manual nilix.gen=g0002"
        ));
        assert!(!should_auto_confirm_kernel(
            "console=ttyS0 root=PARTUUID=abc"
        ));
        assert!(parse_confirm_mode_is_manual(
            "channel = \"rolling\"\nconfirm_mode = \"manual\"\n"
        ));
        assert!(!parse_confirm_mode_is_manual(
            "channel = \"rolling\"\nconfirm_mode = \"auto\"\n"
        ));
        assert!(!should_auto_confirm_kernel_with_policy(
            "console=ttyS0 root=PARTUUID=abc nilix.gen=g0002",
            true
        ));
        // Automatic rollback taint recording still runs under manual policy.
        assert!(should_auto_confirm_kernel_with_policy(
            "console=ttyS0 root=PARTUUID=abc nilix.gen=g0001 nilix.rollback_from=g0002",
            true
        ));
        assert!(should_auto_confirm_kernel_with_policy(
            "console=ttyS0 nilix.confirm=manual nilix.gen=g0001 nilix.rollback_from=g0002",
            false
        ));
    }

    #[test]
    fn test_fstab_and_gpt_esp_resolution() {
        let fstab = "# comment\n\
                     PARTUUID=11111111-2222-3333-4444-555555555555  /          ext3  rw,relatime  0 1\n\
                     PARTUUID=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee  /boot/efi  vfat  rw,umask=0077 0 2\n";
        assert_eq!(
            parse_fstab_esp_entry(fstab),
            Some((
                "PARTUUID=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string(),
                "/boot/efi".to_string()
            ))
        );
        assert_eq!(format_partition_dev_path("vda", 1), "/dev/vda1");
        assert_eq!(format_partition_dev_path("sdd", 1), "/dev/sdd1");
        assert_eq!(format_partition_dev_path("nvme0n1", 1), "/dev/nvme0n1p1");
        assert!(is_whole_disk_dev_name("sdd"));
        assert!(is_whole_disk_dev_name("vda"));
        assert!(is_whole_disk_dev_name("nvme0n1"));
        assert!(!is_whole_disk_dev_name("sdd1"));
        assert!(!is_whole_disk_dev_name("nvme0n1p1"));
        assert!(!is_whole_disk_dev_name("ttyS0"));

        // Build minimal synthetic GPT image with partition 1 having unique GUID aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.
        let mut disk = vec![0u8; 4 * 512];
        // LBA 1: GPT header
        disk[512..520].copy_from_slice(b"EFI PART");
        disk[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes()); // entries LBA = 2
        disk[512 + 80..512 + 84].copy_from_slice(&4u32.to_le_bytes()); // 4 entries
        disk[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes()); // 128 bytes/entry
                                                                         // LBA 2: partition entry 0 (non-zero type GUID + mixed-endian unique GUID)
        let e0 = 2 * 512;
        disk[e0] = 0x28; // non-zero type GUID
        let mixed: [u8; 16] = [
            0xaa, 0xaa, 0xaa, 0xaa, // d1 LE
            0xbb, 0xbb, // d2 LE
            0xcc, 0xcc, // d3 LE
            0xdd, 0xdd, // d4 BE
            0xee, 0xee, 0xee, 0xee, 0xee, 0xee,
        ];
        disk[e0 + 16..e0 + 32].copy_from_slice(&mixed);

        let mut cursor = std::io::Cursor::new(disk);
        assert_eq!(
            find_gpt_part_index_for_uuid(&mut cursor, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
            Some(1)
        );
        assert_eq!(
            find_gpt_part_index_for_uuid(&mut cursor, "00000000-0000-0000-0000-000000000000"),
            None
        );
    }
}
