//! `nilix-run` — Lightweight OCI Runtime Spec v1.0 container runtime for Nilix.
//!
//! Exercises Nilix's Linux-compatible container primitives:
//! - OCI `config.json` bundle specification & `state.json` lifecycle persistence
//! - OverlayFS rootfs layering (`lowerdir`/`upperdir`/`workdir` -> `merged`)
//! - Linux namespaces (`unshare`: UTS, IPC, CGROUP, MNT, NET)
//! - cgroup v2 hierarchy placement (`/sys/fs/cgroup/<cgroupsPath>/cgroup.procs`)
//! - `sethostname`, `chroot` rootfs isolation, `cwd`, and `env` injection.

use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{FromRawFd, RawFd};
use std::path::{Component, Path, PathBuf};
use std::thread;
use std::time::Duration;

use nilix_ipc::json::{parse_json, JsonValue};
use nilix_ipc::sys::{
    self, CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWUTS, LOCK_EX, LOCK_UN,
    MNT_DETACH, MS_BIND, MS_NODEV, MS_NOEXEC, MS_NOSUID, MS_PRIVATE, MS_REC, O_CREAT, O_RDWR,
    SIGCONT, SIGHUP, SIGINT, SIGKILL, SIGPIPE, SIGQUIT, SIGSTOP, SIGTERM, SIGTSTP, SIGUSR1,
    SIGUSR2,
};

pub const DEFAULT_STATE_ROOT: &str = "/run/nilix/containers";
const SUPPORTED_NAMESPACES: &[&str] = &["uts", "ipc", "cgroup", "mount", "network"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciSpec {
    pub oci_version: String,
    pub hostname: Option<String>,
    pub uid: u32,
    pub gid: u32,
    pub additional_gids: Vec<u32>,
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    pub root_path: PathBuf,
    pub root_readonly: bool,
    pub use_overlay: bool,
    pub rootfs_propagation: Option<String>,
    pub namespaces: Vec<String>,
    pub cgroups_path: Option<String>,
}

impl OciSpec {
    pub fn parse(json_str: &str) -> Result<Self, String> {
        let root = parse_json(json_str)?;
        let oci_version = root
            .get("ociVersion")
            .and_then(JsonValue::as_str)
            .unwrap_or("1.0.2")
            .to_string();
        let hostname = root
            .get("hostname")
            .and_then(JsonValue::as_str)
            .map(ToString::to_string);

        let proc_obj = root
            .get("process")
            .ok_or_else(|| "config.json missing 'process' object".to_string())?;
        if proc_obj.as_object().is_none() {
            return Err("config.json 'process' must be an object".to_string());
        }
        match proc_obj.get("terminal") {
            None | Some(JsonValue::Null | JsonValue::Bool(false)) => {}
            Some(JsonValue::Bool(true)) => {
                return Err(
                    "unsupported process.terminal=true: nilix-run does not allocate a PTY"
                        .to_string(),
                );
            }
            _ => return Err("process.terminal must be a boolean".to_string()),
        }
        if !matches!(proc_obj.get("consoleSize"), None | Some(JsonValue::Null)) {
            return Err(
                "unsupported process.consoleSize: nilix-run does not allocate a PTY".to_string(),
            );
        }
        let mut spec_uid = 0u32;
        let mut spec_gid = 0u32;
        let mut spec_additional_gids: Vec<u32> = Vec::new();
        if let Some(user_val) = proc_obj.get("user") {
            if !matches!(user_val, JsonValue::Null) {
                if user_val.as_object().is_none() {
                    return Err("process.user must be an object".to_string());
                }
                let uid = user_val
                    .get("uid")
                    .and_then(JsonValue::as_u32_exact)
                    .ok_or_else(|| {
                        "process.user.uid is required and must be an integer in 0..=4294967295"
                            .to_string()
                    })?;
                let gid = user_val
                    .get("gid")
                    .and_then(JsonValue::as_u32_exact)
                    .ok_or_else(|| {
                        "process.user.gid is required and must be an integer in 0..=4294967295"
                            .to_string()
                    })?;
                let mut extra_gids_vec = Vec::new();
                if let Some(v) = user_val.get("additionalGids") {
                    if !matches!(v, JsonValue::Null) {
                        let arr = v.as_array().ok_or_else(|| {
                            "process.user.additionalGids must be an array of integers".to_string()
                        })?;
                        for item in arr {
                            let g = item.as_u32_exact().ok_or_else(|| {
                                "process.user.additionalGids entries must be integers in 0..=4294967295"
                                    .to_string()
                            })?;
                            extra_gids_vec.push(g);
                        }
                    }
                }
                let extra_gids = !extra_gids_vec.is_empty();
                if uid != 0 || gid != 0 || extra_gids {
                    return Err(format!(
                        "unsupported process.user (uid={}, gid={}, additionalGids={}): nilix-run does not yet drop privileges",
                        uid, gid, extra_gids
                    ));
                }
                spec_uid = uid;
                spec_gid = gid;
                spec_additional_gids = extra_gids_vec;
                if let Some(umask) = user_val.get("umask") {
                    if !matches!(umask, JsonValue::Null) {
                        return Err(
                            "unsupported process.user.umask: nilix-run does not yet apply custom umask"
                                .to_string(),
                        );
                    }
                }
            }
        }
        if let Some(apparmor) = proc_obj.get("apparmorProfile") {
            match apparmor {
                JsonValue::Null => {}
                JsonValue::String(s) if s.is_empty() => {}
                _ => {
                    return Err(
                        "unsupported process.apparmorProfile: nilix-run cannot yet enforce AppArmor profiles"
                            .to_string(),
                    );
                }
            }
        }
        if let Some(selinux) = proc_obj.get("selinuxLabel") {
            match selinux {
                JsonValue::Null => {}
                JsonValue::String(s) if s.is_empty() => {}
                _ => {
                    return Err(
                        "unsupported process.selinuxLabel: nilix-run cannot yet enforce SELinux labels"
                            .to_string(),
                    );
                }
            }
        }
        if let Some(oom) = proc_obj.get("oomScoreAdj") {
            if !matches!(oom, JsonValue::Null) {
                return Err(
                    "unsupported process.oomScoreAdj: nilix-run cannot yet adjust oom_score_adj"
                        .to_string(),
                );
            }
        }
        if let Some(hooks_val) = root.get("hooks") {
            if !matches!(hooks_val, JsonValue::Null) {
                let hooks = hooks_val
                    .as_object()
                    .ok_or_else(|| "hooks must be an object".to_string())?;
                for v in hooks.values() {
                    match v {
                        JsonValue::Null => {}
                        JsonValue::Array(a) if a.is_empty() => {}
                        JsonValue::Array(_) => {
                            return Err(
                                "unsupported hooks: nilix-run does not yet execute OCI lifecycle hooks"
                                    .to_string(),
                            );
                        }
                        _ => {
                            return Err("hooks entries must be arrays".to_string());
                        }
                    }
                }
            }
        }
        if let Some(caps) = proc_obj.get("capabilities") {
            if !matches!(caps, JsonValue::Null) {
                return Err(
                    "unsupported process.capabilities: nilix-run cannot yet enforce capability sets"
                        .to_string(),
                );
            }
        }
        if let Some(nnp) = proc_obj.get("noNewPrivileges") {
            match nnp {
                JsonValue::Null | JsonValue::Bool(false) => {}
                JsonValue::Bool(true) => {
                    return Err(
                        "unsupported process.noNewPrivileges=true: nilix-run does not yet set PR_SET_NO_NEW_PRIVS"
                            .to_string(),
                    );
                }
                _ => {
                    return Err("process.noNewPrivileges must be a boolean".to_string());
                }
            }
        }
        if let Some(rlimits_val) = proc_obj.get("rlimits") {
            match rlimits_val {
                JsonValue::Null => {}
                JsonValue::Array(rlimits) if rlimits.is_empty() => {}
                JsonValue::Array(_) => {
                    return Err(
                        "unsupported process.rlimits: nilix-run cannot yet enforce rlimits"
                            .to_string(),
                    );
                }
                _ => {
                    return Err("process.rlimits must be an array".to_string());
                }
            }
        }
        if let Some(mounts_val) = root.get("mounts") {
            match mounts_val {
                JsonValue::Null => {}
                JsonValue::Array(mounts) if mounts.is_empty() => {}
                JsonValue::Array(_) => {
                    return Err(
                        "unsupported mounts array: nilix-run does not yet apply custom OCI mounts"
                            .to_string(),
                    );
                }
                _ => {
                    return Err("mounts must be an array".to_string());
                }
            }
        }
        let args_arr = proc_obj
            .get("args")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "config.json missing 'process.args' array".to_string())?;
        let mut args = Vec::with_capacity(args_arr.len());
        for a in args_arr {
            let s = a
                .as_str()
                .ok_or_else(|| "process.args entries must be strings".to_string())?;
            args.push(s.to_string());
        }
        if args.is_empty() {
            return Err("process.args must not be empty".to_string());
        }

        let mut env_list = Vec::new();
        if let Some(env_arr) = proc_obj.get("env").and_then(JsonValue::as_array) {
            for e in env_arr {
                if let Some(s) = e.as_str() {
                    env_list.push(s.to_string());
                }
            }
        }
        if env_list.is_empty() {
            env_list
                .push("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into());
            env_list.push("TERM=vt100".into());
        }

        let cwd = proc_obj
            .get("cwd")
            .and_then(JsonValue::as_str)
            .unwrap_or("/")
            .to_string();

        let root_obj = match root.get("root") {
            None | Some(JsonValue::Null) => None,
            Some(v) => {
                if v.as_object().is_none() {
                    return Err("config.json 'root' must be an object".to_string());
                }
                Some(v)
            }
        };
        let root_path = PathBuf::from(match root_obj.and_then(|r| r.get("path")) {
            None | Some(JsonValue::Null) => "rootfs",
            Some(v) => v
                .as_str()
                .ok_or_else(|| "root.path must be a string".to_string())?,
        });
        let root_readonly = false;
        if let Some(ro_val) = root_obj.and_then(|r| r.get("readonly")) {
            match ro_val {
                JsonValue::Null | JsonValue::Bool(false) => {}
                JsonValue::Bool(true) => {
                    return Err(
                        "unsupported root.readonly=true: nilix-run cannot yet enforce read-only rootfs"
                            .to_string(),
                    );
                }
                _ => {
                    return Err("root.readonly must be a boolean".to_string());
                }
            }
        }

        let mut namespaces = Vec::new();
        let mut cgroups_path = None;
        let mut rootfs_propagation = None;
        if let Some(linux) = root.get("linux") {
            if !matches!(linux, JsonValue::Null) {
                if linux.as_object().is_none() {
                    return Err("config.json 'linux' must be an object".to_string());
                }
                if let Some(prop_val) = linux.get("rootfsPropagation") {
                    match prop_val {
                        JsonValue::Null => {}
                        JsonValue::String(s) if s.is_empty() => {}
                        JsonValue::String(s) if s == "private" => {
                            rootfs_propagation = Some(s.clone());
                        }
                        JsonValue::String(other) => {
                            return Err(format!(
                                "unsupported linux.rootfsPropagation='{}': nilix-run only supports 'private'",
                                other
                            ));
                        }
                        _ => {
                            return Err("linux.rootfsPropagation must be a string".to_string());
                        }
                    }
                }
                if let Some(seccomp) = linux.get("seccomp") {
                    if !matches!(seccomp, JsonValue::Null) {
                        return Err(
                            "unsupported linux.seccomp: nilix-run cannot yet load seccomp-BPF profiles"
                                .to_string(),
                        );
                    }
                }
                if let Some(res_val) = linux.get("resources") {
                    match res_val {
                        JsonValue::Null => {}
                        JsonValue::Object(resources) if resources.is_empty() => {}
                        JsonValue::Object(_) => {
                            return Err(
                                "unsupported linux.resources: nilix-run cannot yet enforce cgroup resource limits"
                                    .to_string(),
                            );
                        }
                        _ => return Err("linux.resources must be an object".to_string()),
                    }
                }
                if let Some(masked_val) = linux.get("maskedPaths") {
                    match masked_val {
                        JsonValue::Null => {}
                        JsonValue::Array(masked) if masked.is_empty() => {}
                        JsonValue::Array(_) => {
                            return Err(
                                "unsupported linux.maskedPaths: nilix-run cannot yet mask paths"
                                    .to_string(),
                            );
                        }
                        _ => return Err("linux.maskedPaths must be an array".to_string()),
                    }
                }
                if let Some(ro_val) = linux.get("readonlyPaths") {
                    match ro_val {
                        JsonValue::Null => {}
                        JsonValue::Array(ro_paths) if ro_paths.is_empty() => {}
                        JsonValue::Array(_) => {
                            return Err(
                                "unsupported linux.readonlyPaths: nilix-run cannot yet enforce readonly paths"
                                    .to_string(),
                            );
                        }
                        _ => return Err("linux.readonlyPaths must be an array".to_string()),
                    }
                }
                if let Some(dev_val) = linux.get("devices") {
                    match dev_val {
                        JsonValue::Null => {}
                        JsonValue::Array(devices) if devices.is_empty() => {}
                        JsonValue::Array(_) => {
                            return Err(
                                "unsupported linux.devices: nilix-run cannot yet provision device nodes"
                                    .to_string(),
                            );
                        }
                        _ => return Err("linux.devices must be an array".to_string()),
                    }
                }
                if let Some(sys_val) = linux.get("sysctl") {
                    match sys_val {
                        JsonValue::Null => {}
                        JsonValue::Object(sysctl) if sysctl.is_empty() => {}
                        JsonValue::Object(_) => {
                            return Err(
                                "unsupported linux.sysctl: nilix-run cannot yet apply sysctl overrides"
                                    .to_string(),
                            );
                        }
                        _ => return Err("linux.sysctl must be an object".to_string()),
                    }
                }
                for map_key in ["uidMappings", "gidMappings"] {
                    if let Some(map_val) = linux.get(map_key) {
                        match map_val {
                            JsonValue::Null => {}
                            JsonValue::Array(arr) if arr.is_empty() => {}
                            JsonValue::Array(_) => {
                                return Err(format!(
                                    "unsupported linux.{}: user namespace ID mappings are not yet implemented",
                                    map_key
                                ));
                            }
                            _ => return Err(format!("linux.{} must be an array", map_key)),
                        }
                    }
                }
                if let Some(ns_val) = linux.get("namespaces") {
                    if !matches!(ns_val, JsonValue::Null) {
                        let ns_arr = ns_val
                            .as_array()
                            .ok_or_else(|| "linux.namespaces must be an array".to_string())?;
                        for ns in ns_arr {
                            let Some(ty) = ns.get("type").and_then(JsonValue::as_str) else {
                                return Err(
                                    "linux.namespaces entry missing string 'type'".to_string()
                                );
                            };
                            if !SUPPORTED_NAMESPACES.contains(&ty) {
                                return Err(format!(
                                    "unsupported linux namespace type '{}': supported types are {}",
                                    ty,
                                    SUPPORTED_NAMESPACES.join(", ")
                                ));
                            }
                            if let Some(path_val) = ns.get("path") {
                                match path_val {
                                    JsonValue::Null => {}
                                    JsonValue::String(path) if path.is_empty() => {}
                                    JsonValue::String(path) => {
                                        return Err(format!(
                                            "unsupported linux.namespaces[type={}].path='{}': joining existing namespaces via setns is not yet implemented",
                                            ty, path
                                        ));
                                    }
                                    _ => {
                                        return Err(format!(
                                            "linux.namespaces[type={}].path must be a string",
                                            ty
                                        ));
                                    }
                                }
                            }
                            namespaces.push(ty.to_string());
                        }
                    }
                }
                cgroups_path = match linux.get("cgroupsPath") {
                    None | Some(JsonValue::Null) => None,
                    Some(v) => Some(
                        v.as_str()
                            .ok_or_else(|| "linux.cgroupsPath must be a string".to_string())?
                            .to_string(),
                    ),
                };
            }
        }

        let use_overlay = root
            .get("annotations")
            .and_then(|a| a.get("org.nilix.rootfs.overlay"))
            .and_then(JsonValue::as_str)
            .map(|v| matches!(v, "true" | "1" | "yes"))
            .unwrap_or(false);

        if rootfs_propagation.is_some() && !namespaces.iter().any(|n| n == "mount") {
            return Err(
                "linux.rootfsPropagation requires a 'mount' namespace in linux.namespaces"
                    .to_string(),
            );
        }

        Ok(OciSpec {
            oci_version,
            hostname,
            uid: spec_uid,
            gid: spec_gid,
            additional_gids: spec_additional_gids,
            args,
            env: env_list,
            cwd,
            root_path,
            root_readonly,
            use_overlay,
            rootfs_propagation,
            namespaces,
            cgroups_path,
        })
    }

    pub fn unshare_flags(&self) -> i32 {
        let mut flags = 0;
        for ns in &self.namespaces {
            match ns.as_str() {
                "uts" => flags |= CLONE_NEWUTS,
                "ipc" => flags |= CLONE_NEWIPC,
                "cgroup" => flags |= CLONE_NEWCGROUP,
                "mount" => flags |= CLONE_NEWNS,
                "network" => flags |= CLONE_NEWNET,
                _ => {}
            }
        }
        flags
    }
}

/// Confirmed cgroup directory created by `nilix-run`, bound to its `(dev, ino)`
/// inode identity so cleanup can never delete a directory later recreated by
/// another owner (even under a different `--root`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TrackedCgroupDir {
    path: String,
    dev: u64,
    ino: u64,
}

impl TrackedCgroupDir {
    fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("path".into(), JsonValue::String(self.path.clone()));
        m.insert("dev".into(), JsonValue::String(self.dev.to_string()));
        m.insert("ino".into(), JsonValue::String(self.ino.to_string()));
        JsonValue::Object(m)
    }

    fn from_json_value(v: &JsonValue) -> Option<Self> {
        let path = v.get("path")?.as_str()?.to_string();
        let dev = parse_u64_field(v, "dev")?;
        let ino = parse_u64_field(v, "ino")?;
        Some(Self { path, dev, ino })
    }
}

#[derive(Debug, Clone)]
struct ContainerState {
    oci_version: String,
    id: String,
    status: String,
    boot_id: String,
    pid_ns: String,
    pid: i32,
    pid_start_time: u64,
    launcher_pid: i32,
    launcher_start_time: u64,
    bundle: String,
    hostname: String,
    planned_cgroup_dirs: Vec<String>,
    created_cgroup_dirs: Vec<TrackedCgroupDir>,
}

impl ContainerState {
    fn to_json(&self) -> String {
        let mut map = BTreeMap::new();
        map.insert(
            "ociVersion".into(),
            JsonValue::String(self.oci_version.clone()),
        );
        map.insert("id".into(), JsonValue::String(self.id.clone()));
        map.insert("status".into(), JsonValue::String(self.status.clone()));
        map.insert("bootId".into(), JsonValue::String(self.boot_id.clone()));
        map.insert("pidNs".into(), JsonValue::String(self.pid_ns.clone()));
        map.insert("pid".into(), JsonValue::Number(self.pid as f64));
        map.insert(
            "pidStartTime".into(),
            JsonValue::String(self.pid_start_time.to_string()),
        );
        map.insert(
            "launcherPid".into(),
            JsonValue::Number(self.launcher_pid as f64),
        );
        map.insert(
            "launcherStartTime".into(),
            JsonValue::String(self.launcher_start_time.to_string()),
        );
        map.insert("bundle".into(), JsonValue::String(self.bundle.clone()));
        map.insert("hostname".into(), JsonValue::String(self.hostname.clone()));
        map.insert(
            "plannedCgroupDirs".into(),
            JsonValue::Array(
                self.planned_cgroup_dirs
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        map.insert(
            "createdCgroupDirs".into(),
            JsonValue::Array(
                self.created_cgroup_dirs
                    .iter()
                    .map(TrackedCgroupDir::to_json_value)
                    .collect(),
            ),
        );
        JsonValue::Object(map).to_json_string()
    }
}

/// Stable state-root exclusive lock stored in a single `.state.lock` file so
/// concurrent `run` reservation, cleanup, and `delete` calls are serialized
/// while bounding lock storage to one inode regardless of container ID churn.
struct StateLock {
    fd: RawFd,
}

impl StateLock {
    fn acquire(state_root: &Path) -> Result<Self, String> {
        fs::create_dir_all(state_root)
            .map_err(|e| format!("mkdir {}: {}", state_root.display(), e))?;
        let lock_path = state_root.join(".state.lock");
        let fd = sys::open_raw(&lock_path, O_RDWR | O_CREAT, 0o600)
            .map_err(|e| format!("open lock {}: {}", lock_path.display(), e))?;
        if let Err(e) = sys::flock_raw(fd, LOCK_EX) {
            sys::close_raw(fd);
            return Err(format!("flock {}: {}", lock_path.display(), e));
        }
        Ok(Self { fd })
    }
}

impl Drop for StateLock {
    fn drop(&mut self) {
        let _ = sys::flock_raw(self.fd, LOCK_UN);
        sys::close_raw(self.fd);
    }
}

const ERRNO_EPERM: i32 = 1;
const ERRNO_ENOENT: i32 = 2;
const ERRNO_ESRCH: i32 = 3;
const ERRNO_EACCES: i32 = 13;
const ERRNO_EBUSY: i32 = 16;
const ERRNO_ENOTDIR: i32 = 20;
const ERRNO_EISDIR: i32 = 21;
const ERRNO_ENAMETOOLONG: i32 = 36;
const ERRNO_ELOOP: i32 = 40;

/// Bounded exponential backoff delays (milliseconds) when retrying transient
/// `EBUSY` on `rmdir(2)` during container teardown while kernel deferred
/// cgroup teardown / uncharges settle (255 ms total worst-case budget).
const CGROUP_RMDIR_RETRY_DELAYS_MS: &[u64] = &[5, 10, 20, 40, 80, 100];

const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
const PID_NS_PATH: &str = "/proc/self/ns/pid";
const CGROUP_FS_ROOT: &str = "/sys/fs/cgroup";

fn read_boot_id() -> Result<String, String> {
    let raw =
        fs::read_to_string(BOOT_ID_PATH).map_err(|e| format!("read {}: {}", BOOT_ID_PATH, e))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{} is empty", BOOT_ID_PATH));
    }
    Ok(trimmed.to_string())
}

fn read_pid_ns_id() -> Result<String, String> {
    let target =
        fs::read_link(PID_NS_PATH).map_err(|e| format!("readlink {}: {}", PID_NS_PATH, e))?;
    let s = target.to_string_lossy().trim().to_string();
    if s.is_empty() {
        return Err(format!("{} symlink target is empty", PID_NS_PATH));
    }
    Ok(s)
}

/// Parse proc(5) field 22 (`starttime`) from `/proc/<pid>/stat`.
/// Both Linux and Nilix emit the process start timestamp in clock ticks since boot,
/// which stays constant across reparenting.
fn read_proc_stat_starttime(pid: i32) -> io::Result<u64> {
    let path = format!("/proc/{}/stat", pid);
    let raw = fs::read_to_string(&path)?;
    let rparen = raw.rfind(')').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("malformed {} (missing closing paren)", path),
        )
    })?;
    let fields: Vec<&str> = raw[rparen + 1..].split_whitespace().collect();
    // After `)`, index 0 is field 3 (state) and index 19 is field 22 (starttime).
    if fields.len() < 20 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("malformed {} (too few fields)", path),
        ));
    }
    fields[19].parse::<u64>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid starttime in {}", path),
        )
    })
}

fn parse_u64_field(v: &JsonValue, key: &str) -> Option<u64> {
    match v.get(key)? {
        JsonValue::String(s) => s.parse::<u64>().ok(),
        JsonValue::Number(n) if *n >= 0.0 => Some(*n as u64),
        _ => None,
    }
}

fn classify_pidfd_liveness_with<F>(
    open_res: io::Result<RawFd>,
    pid: i32,
    recorded_start_time: Option<u64>,
    read_stat: F,
) -> Result<bool, String>
where
    F: FnOnce(i32) -> io::Result<u64>,
{
    let pfd = match open_res {
        Ok(fd) => fd,
        Err(e) if e.raw_os_error() == Some(ERRNO_ESRCH) => return Ok(false),
        Err(e) => {
            return Err(format!(
                "cannot verify liveness of pid {} (pidfd_open failed: {}); refusing cleanup",
                pid, e
            ));
        }
    };
    let res = (|| {
        if let Some(expected_start) = recorded_start_time {
            if expected_start > 0 {
                match read_stat(pid) {
                    Ok(observed_start) if observed_start != expected_start => return Ok(false),
                    Ok(_) => {}
                    Err(e) => {
                        // A missing `/proc/<pid>/stat` can mean either that the
                        // process just exited OR that `/proc` is absent in this
                        // mount namespace. Probe the already-open pidfd before
                        // deciding: only a confirmed ESRCH proves exit.
                        return match sys::pidfd_send_signal(pfd, 0) {
                            Err(se) if se.raw_os_error() == Some(ERRNO_ESRCH) => Ok(false),
                            Ok(()) | Err(_) => Err(format!(
                                "cannot confirm identity of live pid {} via /proc/{}/stat ({}); refusing cleanup",
                                pid, pid, e
                            )),
                        };
                    }
                }
            }
        }
        match sys::pidfd_send_signal(pfd, 0) {
            Ok(()) => Ok(true),
            Err(e) if e.raw_os_error() == Some(ERRNO_ESRCH) => Ok(false),
            Err(e) if e.raw_os_error() == Some(ERRNO_EPERM) => Ok(true),
            Err(e) => Err(format!(
                "cannot probe pid {} via pidfd ({}); refusing cleanup",
                pid, e
            )),
        }
    })();
    sys::close_raw(pfd);
    res
}

fn classify_pidfd_liveness(
    open_res: io::Result<RawFd>,
    pid: i32,
    recorded_start_time: Option<u64>,
) -> Result<bool, String> {
    classify_pidfd_liveness_with(open_res, pid, recorded_start_time, read_proc_stat_starttime)
}

/// Check whether the exact process incarnation `(pid, recorded_start_time)` is
/// still alive using a race-safe `pidfd`. Propagates inspection errors (such as
/// `EMFILE` or missing `/proc`) so callers fail closed instead of mistaking
/// inspection failures for process exit.
fn is_process_identity_alive(pid: i32, recorded_start_time: Option<u64>) -> Result<bool, String> {
    if pid <= 0 {
        return Ok(false);
    }
    classify_pidfd_liveness(sys::pidfd_open(pid, 0), pid, recorded_start_time)
}

/// Verify boot ID, PID namespace identity, and kernel-backed `starttime`
/// through an already-opened `pidfd`, then deliver `sig` via `pidfd_send_signal`.
fn signal_verified_process(
    pid: i32,
    recorded_boot_id: &str,
    current_boot_id: &str,
    recorded_pid_ns: &str,
    current_pid_ns: &str,
    recorded_start_time: u64,
    sig: i32,
) -> Result<(), String> {
    if recorded_boot_id.is_empty() || recorded_boot_id != current_boot_id {
        return Err(format!(
            "stale container state for pid {}: bootId '{}' does not match current boot '{}'",
            pid, recorded_boot_id, current_boot_id
        ));
    }
    if recorded_pid_ns.is_empty() || recorded_pid_ns != current_pid_ns {
        return Err(format!(
            "PID namespace mismatch for pid {}: recorded '{}' != current '{}'; refusing to signal",
            pid, recorded_pid_ns, current_pid_ns
        ));
    }
    if recorded_start_time == 0 {
        return Err(format!(
            "container pid {} has zero recorded starttime; refusing to signal unverified process",
            pid
        ));
    }
    let pfd = sys::pidfd_open(pid, 0)
        .map_err(|e| format!("pidfd_open({}): {} (stale or exited container)", pid, e))?;
    let res = (|| {
        let observed_start = read_proc_stat_starttime(pid)
            .map_err(|e| format!("cannot verify process identity for pid {}: {}", pid, e))?;
        if observed_start == 0 || observed_start != recorded_start_time {
            return Err(format!(
                "stale container pid {}: starttime mismatch (expected {}, observed {})",
                pid, recorded_start_time, observed_start
            ));
        }
        sys::pidfd_send_signal(pfd, sig)
            .map_err(|e| format!("pidfd_send_signal(pid={}, sig={}): {}", pid, sig, e))
    })();
    sys::close_raw(pfd);
    res
}

fn exec_via_path_with<F>(args: &[String], env_list: &[String], mut try_exec: F) -> (i32, String)
where
    F: FnMut(&Path) -> Result<(), io::Error>,
{
    let Some(arg0) = args.first() else {
        return (127, "empty process.args".to_string());
    };
    if arg0.is_empty() {
        return (127, "empty executable name".to_string());
    }
    if arg0.contains('/') {
        return match try_exec(Path::new(arg0)) {
            Ok(()) => (0, String::new()),
            Err(e) => {
                let code = match e.raw_os_error() {
                    Some(ERRNO_ENOENT | ERRNO_ENOTDIR) => 127,
                    _ => 126,
                };
                (code, format!("execve({}) failed: {}", arg0, e))
            }
        };
    }

    let path_val = env_list
        .iter()
        .rev()
        .find_map(|e| e.strip_prefix("PATH="))
        .unwrap_or("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    let mut deferred_denied: Option<(PathBuf, io::Error)> = None;

    for dir in path_val.split(':') {
        let base = if dir.is_empty() { "." } else { dir };
        let candidate = Path::new(base).join(arg0);
        match try_exec(&candidate) {
            Ok(()) => return (0, String::new()),
            Err(e) => match e.raw_os_error() {
                Some(ERRNO_ENOENT | ERRNO_ENOTDIR) => continue,
                Some(ERRNO_EACCES | ERRNO_EISDIR | ERRNO_ELOOP | ERRNO_ENAMETOOLONG) => {
                    if deferred_denied.is_none() {
                        deferred_denied = Some((candidate, e));
                    }
                    continue;
                }
                _ => {
                    return (
                        126,
                        format!("execve({}) failed: {}", candidate.display(), e),
                    );
                }
            },
        }
    }

    if let Some((path, err)) = deferred_denied {
        (126, format!("execve({}) failed: {}", path.display(), err))
    } else {
        (
            127,
            format!("executable '{}' not found in container PATH", arg0),
        )
    }
}

fn exec_container_command(args: &[String], env_list: &[String]) -> (i32, String) {
    exec_via_path_with(args, env_list, |candidate| {
        Err(sys::exec_program(candidate, args, env_list))
    })
}

fn parse_signal(sig_str: Option<&str>) -> Result<i32, String> {
    let Some(raw) = sig_str else {
        return Ok(SIGTERM);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty signal specification".to_string());
    }
    if let Ok(num) = trimmed.parse::<i32>() {
        if (1..=64).contains(&num) {
            return Ok(num);
        }
        return Err(format!("unsupported signal number '{}'", raw));
    }
    let upper = trimmed.to_ascii_uppercase();
    let name = upper.strip_prefix("SIG").unwrap_or(&upper);
    match name {
        "HUP" => Ok(SIGHUP),
        "INT" => Ok(SIGINT),
        "QUIT" => Ok(SIGQUIT),
        "KILL" => Ok(SIGKILL),
        "USR1" => Ok(SIGUSR1),
        "USR2" => Ok(SIGUSR2),
        "PIPE" => Ok(SIGPIPE),
        "TERM" => Ok(SIGTERM),
        "CONT" => Ok(SIGCONT),
        "STOP" => Ok(SIGSTOP),
        "TSTP" => Ok(SIGTSTP),
        _ => Err(format!("unknown signal '{}'", raw)),
    }
}

/// Validate that a cgroup directory path stays strictly beneath `cgroup_root`.
fn is_safe_cgroup_subpath(cgroup_root: &Path, path: &Path) -> bool {
    path.starts_with(cgroup_root)
        && path != cgroup_root
        && !path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
}

/// Collect confirmed cgroup directories still claimed in `state.json` by any
/// OTHER valid same-boot container under `state_root` (`id != exclude_id`).
/// Unrelated directories (such as `lost+found` on an ext mount point or dirs
/// with invalid container IDs / no `state.json`) are skipped cleanly.
/// Caller must hold `StateLock` on `state_root`.
fn collect_claimed_cgroup_dirs(
    state_root: &Path,
    current_boot_id: &str,
    exclude_id: Option<&str>,
) -> Result<HashSet<TrackedCgroupDir>, String> {
    if current_boot_id.is_empty() {
        return Err("cannot check cgroup owners without a valid current bootId".to_string());
    }
    let mut claimed = HashSet::new();
    let entries = match fs::read_dir(state_root) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(claimed),
        Err(e) => return Err(format!("read_dir {}: {}", state_root.display(), e)),
    };
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir entry {}: {}", state_root.display(), e))?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if validate_container_id(name_str).is_err() || exclude_id == Some(name_str) {
            continue;
        }
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let st_path = dir.join("state.json");
        let raw = match fs::read_to_string(&st_path) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "read {} while checking cgroup owners: {}",
                    st_path.display(),
                    e
                ));
            }
        };
        let v = parse_json(&raw).map_err(|e| {
            format!(
                "parse {} while checking cgroup owners: {}",
                st_path.display(),
                e
            )
        })?;
        let recorded_boot = v.get("bootId").and_then(JsonValue::as_str).unwrap_or("");
        if recorded_boot != current_boot_id {
            continue;
        }
        if let Some(arr) = v.get("createdCgroupDirs").and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(tracked) = TrackedCgroupDir::from_json_value(item) {
                    claimed.insert(tracked);
                }
            }
        }
    }
    Ok(claimed)
}

/// Returns `Ok(true)` if `path` exists, `Ok(false)` ONLY when `symlink_metadata`
/// confirms `ErrorKind::NotFound`, and `Err(e)` on permission or I/O errors so
/// recovery never treats an unreadable ancestor as a missing directory.
fn path_exists_checked(path: &Path) -> Result<bool, io::Error> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Returns `true` if `dir` contains any child subdirectory.
/// By tree well-foundedness, a retry batch can only make progress on the next
/// `rmdir` pass if at least one remaining entry is a true leaf with zero child
/// subdirectories; used to skip backoff sleep when every remaining entry is a
/// non-leaf parent blocked on an external child subtree.
fn has_any_child_dir(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            return true;
        }
    }
    false
}

/// Remove confirmed cgroup directories created by `nilix-run` in deepest-first
/// order, verifying each directory's `(dev, ino)` identity before every `rmdir`
/// attempt so an abandoned or stale record can never remove a directory
/// recreated by another owner (even under a different `--root`). Transient
/// `EBUSY` failures (e.g. deferred kernel cgroup charge drain immediately after
/// `waitpid`) are retried using `retry_delays_ms` unless every remaining busy
/// entry has an external child directory. Any directory that remains busy is
/// persisted into `<state_root>/.pending_cgroups` for reconciliation by
/// subsequent `nilix-run` invocations on `state_root`, together with any
/// unverified legacy path-only entries from a same-boot upgrade.
///
/// Caller must hold `StateLock` on `state_root`.
#[allow(clippy::too_many_arguments)]
fn remove_created_cgroups_with_retry_under_with<R, S>(
    state_root: &Path,
    cgroup_root: &Path,
    current_boot_id: &str,
    exclude_id: Option<&str>,
    newly_done: &[TrackedCgroupDir],
    extra_legacy_unverified: &[String],
    retry_delays_ms: &[u64],
    mut remove_dir_fn: R,
    mut sleep_ms_fn: S,
) -> Result<(), String>
where
    R: FnMut(&Path) -> io::Result<()>,
    S: FnMut(u64),
{
    let pending_path = state_root.join(".pending_cgroups");
    let mut candidates: Vec<TrackedCgroupDir> = Vec::new();
    // Preserve legacy string-only paths from an earlier journal/state format
    // within the same boot without blindly removing them or breaking runs.
    let mut legacy_unverified: Vec<String> = Vec::new();
    let mut pending_raw: Option<String> = None;
    let mut legacy_pruned = false;

    match fs::read_to_string(&pending_path) {
        Ok(raw) => {
            let v =
                parse_json(&raw).map_err(|e| format!("parse {}: {}", pending_path.display(), e))?;
            let recorded_boot = v
                .get("bootId")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| format!("missing bootId in {}", pending_path.display()))?;
            let arr = v
                .get("dirs")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| format!("missing dirs array in {}", pending_path.display()))?;
            if current_boot_id.is_empty() {
                return Err(format!(
                    "cannot reconcile {} without a valid current bootId",
                    pending_path.display()
                ));
            }
            if !recorded_boot.is_empty() && recorded_boot == current_boot_id {
                for item in arr {
                    if let Some(tracked) = TrackedCgroupDir::from_json_value(item) {
                        candidates.push(tracked);
                    } else if let Some(legacy_path) = item.as_str() {
                        // Drop a legacy path ONLY on confirmed NotFound; keep it on Ok(true) OR Err(_).
                        let still_relevant =
                            !matches!(path_exists_checked(Path::new(legacy_path)), Ok(false));
                        if still_relevant {
                            if !legacy_unverified.iter().any(|p| p == legacy_path) {
                                legacy_unverified.push(legacy_path.to_string());
                            }
                        } else {
                            legacy_pruned = true;
                        }
                    } else {
                        return Err(format!(
                            "malformed tracked cgroup entry in {} dirs",
                            pending_path.display()
                        ));
                    }
                }
            }
            pending_raw = Some(raw);
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("read {}: {}", pending_path.display(), e));
        }
    }

    let pending_existed = pending_raw.is_some();
    if current_boot_id.is_empty()
        && (pending_existed || !newly_done.is_empty() || !extra_legacy_unverified.is_empty())
    {
        return Err("cannot clean up or persist cgroup dirs without a valid bootId".to_string());
    }

    let mut added_legacy = false;
    for legacy_path in extra_legacy_unverified {
        let still_relevant = !matches!(path_exists_checked(Path::new(legacy_path)), Ok(false));
        if still_relevant && !legacy_unverified.iter().any(|p| p == legacy_path) {
            legacy_unverified.push(legacy_path.clone());
            added_legacy = true;
        }
    }

    for d in newly_done {
        if !candidates.contains(d) {
            candidates.push(d.clone());
        }
    }

    if candidates.is_empty() && !added_legacy && !legacy_pruned {
        if pending_existed && legacy_unverified.is_empty() {
            match fs::remove_file(&pending_path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("remove {}: {}", pending_path.display(), e)),
            }
        }
        return Ok(());
    }

    let mut still_busy: Vec<TrackedCgroupDir> = Vec::new();
    if !candidates.is_empty() {
        // Sort deepest-first (by component count, then length) so child groups are
        // removed before their parent groups.
        candidates.sort_by(|a, b| {
            let ca = Path::new(&a.path).components().count();
            let cb = Path::new(&b.path).components().count();
            cb.cmp(&ca)
                .then_with(|| b.path.len().cmp(&a.path.len()))
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.dev.cmp(&b.dev))
                .then_with(|| a.ino.cmp(&b.ino))
        });
        candidates.dedup();

        let claimed_by_others =
            collect_claimed_cgroup_dirs(state_root, current_boot_id, exclude_id)?;

        let mut remaining: Vec<TrackedCgroupDir> = candidates
            .into_iter()
            .filter(|entry| {
                is_safe_cgroup_subpath(cgroup_root, Path::new(&entry.path))
                    && !claimed_by_others.contains(entry)
            })
            .collect();
        let mut non_retryable: Vec<TrackedCgroupDir> = Vec::new();

        for attempt in 0..=retry_delays_ms.len() {
            let mut next_ebusy: Vec<TrackedCgroupDir> = Vec::new();
            for entry in remaining {
                let path = Path::new(&entry.path);
                // If a strict descendant is already queued for EBUSY retry in
                // this pass, defer the parent directly without issuing a
                // guaranteed-failing `rmdir` (which on non-cgroup filesystems
                // returns ENOTEMPTY rather than EBUSY).
                if next_ebusy.iter().any(|child| {
                    let cp = Path::new(&child.path);
                    cp != path && cp.starts_with(path)
                }) {
                    next_ebusy.push(entry);
                    continue;
                }
                // Re-verify exact `(dev, ino)` identity before every `rmdir`
                // attempt so we never delete a directory recreated by another
                // owner at the same path.
                match fs::symlink_metadata(path) {
                    Ok(meta) => {
                        if !meta.is_dir() || meta.dev() != entry.dev || meta.ino() != entry.ino {
                            continue;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(_) => {
                        non_retryable.push(entry);
                        continue;
                    }
                }
                match remove_dir_fn(path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) if e.raw_os_error() == Some(ERRNO_EBUSY) => next_ebusy.push(entry),
                    Err(_) => non_retryable.push(entry),
                }
            }
            remaining = next_ebusy;
            if remaining.is_empty() || attempt == retry_delays_ms.len() {
                break;
            }
            let any_leaf_retryable = remaining
                .iter()
                .any(|e| !has_any_child_dir(Path::new(&e.path)));
            if !any_leaf_retryable {
                break;
            }
            sleep_ms_fn(retry_delays_ms[attempt]);
        }

        still_busy = non_retryable;
        still_busy.extend(remaining);
    }

    if still_busy.is_empty() && legacy_unverified.is_empty() {
        if pending_existed {
            match fs::remove_file(&pending_path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("remove {}: {}", pending_path.display(), e)),
            }
        }
        return Ok(());
    }
    if current_boot_id.is_empty() {
        return Err(format!(
            "cannot persist {} busy cgroup dir(s) without a valid bootId",
            still_busy.len()
        ));
    }

    let mut dirs_json: Vec<JsonValue> = still_busy
        .iter()
        .map(TrackedCgroupDir::to_json_value)
        .collect();
    for legacy in legacy_unverified {
        dirs_json.push(JsonValue::String(legacy));
    }
    let mut map = BTreeMap::new();
    map.insert(
        "bootId".into(),
        JsonValue::String(current_boot_id.to_string()),
    );
    map.insert("dirs".into(), JsonValue::Array(dirs_json));
    let payload = format!("{}\n", JsonValue::Object(map).to_json_string());
    if pending_raw.as_deref() == Some(payload.as_str()) {
        return Ok(());
    }
    let tmp = state_root.join(format!(".pending_cgroups.tmp.{}", sys::pid()));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| format!("open {}: {}", tmp.display(), e))?;
        f.write_all(payload.as_bytes())
            .map_err(|e| format!("write {}: {}", tmp.display(), e))?;
        f.flush()
            .map_err(|e| format!("flush {}: {}", tmp.display(), e))?;
    }
    fs::rename(&tmp, &pending_path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!(
            "rename {} -> {}: {}",
            tmp.display(),
            pending_path.display(),
            e
        )
    })
}

fn remove_created_cgroups_with_retry_under(
    state_root: &Path,
    cgroup_root: &Path,
    current_boot_id: &str,
    exclude_id: Option<&str>,
    newly_done: &[TrackedCgroupDir],
    extra_legacy_unverified: &[String],
) -> Result<(), String> {
    remove_created_cgroups_with_retry_under_with(
        state_root,
        cgroup_root,
        current_boot_id,
        exclude_id,
        newly_done,
        extra_legacy_unverified,
        CGROUP_RMDIR_RETRY_DELAYS_MS,
        |p| fs::remove_dir(p),
        |ms| thread::sleep(Duration::from_millis(ms)),
    )
}

fn remove_created_cgroups_with_retry(
    state_root: &Path,
    current_boot_id: &str,
    exclude_id: Option<&str>,
    newly_done: &[TrackedCgroupDir],
    extra_legacy_unverified: &[String],
) -> Result<(), String> {
    remove_created_cgroups_with_retry_under(
        state_root,
        Path::new(CGROUP_FS_ROOT),
        current_boot_id,
        exclude_id,
        newly_done,
        extra_legacy_unverified,
    )
}

/// Opportunistic single-pass reconciliation of `<state_root>/.pending_cgroups`
/// when `StateLock` is already held by the caller.
fn reconcile_pending_cgroups_locked_under_best_effort(
    state_root: &Path,
    cgroup_root: &Path,
    current_boot_id: &str,
) {
    if !matches!(
        path_exists_checked(&state_root.join(".pending_cgroups")),
        Ok(true)
    ) {
        return;
    }
    let _ = remove_created_cgroups_with_retry_under_with(
        state_root,
        cgroup_root,
        current_boot_id,
        None,
        &[],
        &[],
        &[],
        |p| fs::remove_dir(p),
        |_| {},
    );
}

fn reconcile_pending_cgroups_locked_best_effort(state_root: &Path, current_boot_id: &str) {
    reconcile_pending_cgroups_locked_under_best_effort(
        state_root,
        Path::new(CGROUP_FS_ROOT),
        current_boot_id,
    );
}

/// Opportunistic single-pass reconciliation of `<state_root>/.pending_cgroups`
/// for commands (`list`, `state`, `kill`) that do not otherwise hold
/// `StateLock`. Fast-paths without touching the filesystem or creating
/// `state_root` / `.state.lock` when `.pending_cgroups` is absent.
fn reconcile_pending_cgroups_under_best_effort(state_root: &Path, cgroup_root: &Path) {
    if !matches!(
        path_exists_checked(&state_root.join(".pending_cgroups")),
        Ok(true)
    ) {
        return;
    }
    let Ok(current_boot_id) = read_boot_id() else {
        return;
    };
    let Ok(_state_lock) = StateLock::acquire(state_root) else {
        return;
    };
    reconcile_pending_cgroups_locked_under_best_effort(state_root, cgroup_root, &current_boot_id);
}

fn reconcile_pending_cgroups_best_effort(state_root: &Path) {
    reconcile_pending_cgroups_under_best_effort(state_root, Path::new(CGROUP_FS_ROOT));
}

fn cgroup_io_error(action: &str, path: &Path, err: io::Error) -> String {
    let hint = if err.kind() == io::ErrorKind::PermissionDenied {
        " (cgroup placement requires root or delegated cgroup v2 permissions)"
    } else {
        ""
    };
    format!("{} {}: {}{}", action, path.display(), err, hint)
}

fn plan_cgroup_dirs_under(cgroup_root: &Path, rel: &str) -> Result<Vec<String>, String> {
    let mut cur = cgroup_root.to_path_buf();
    let mut planned_shallow_to_deep: Vec<PathBuf> = Vec::new();
    for part in rel.split('/') {
        cur.push(part);
        match fs::metadata(&cur) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(format!(
                        "cgroup path {} exists and is not a directory",
                        cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                planned_shallow_to_deep.push(cur.clone());
            }
            Err(e) => {
                return Err(cgroup_io_error("stat cgroup dir", &cur, e));
            }
        }
    }
    Ok(planned_shallow_to_deep
        .into_iter()
        .rev()
        .map(|p| p.display().to_string())
        .collect())
}

fn create_cgroup_dirs_under_with_hook<F>(
    cgroup_root: &Path,
    rel: &str,
    mut on_created: F,
) -> Result<(PathBuf, Vec<TrackedCgroupDir>), (String, Vec<TrackedCgroupDir>)>
where
    F: FnMut(&TrackedCgroupDir) -> Result<(), String>,
{
    let mut cur = cgroup_root.to_path_buf();
    let mut created_shallow_to_deep: Vec<TrackedCgroupDir> = Vec::new();
    for part in rel.split('/') {
        cur.push(part);
        match fs::create_dir(&cur) {
            Ok(()) => {
                let meta = match fs::symlink_metadata(&cur) {
                    Ok(m) => m,
                    Err(e) => {
                        let _ = fs::remove_dir(&cur);
                        let created_deepest_first: Vec<TrackedCgroupDir> =
                            created_shallow_to_deep.into_iter().rev().collect();
                        return Err((
                            cgroup_io_error("stat created cgroup dir", &cur, e),
                            created_deepest_first,
                        ));
                    }
                };
                let tracked = TrackedCgroupDir {
                    path: cur.display().to_string(),
                    dev: meta.dev(),
                    ino: meta.ino(),
                };
                created_shallow_to_deep.push(tracked.clone());
                if let Err(e) = on_created(&tracked) {
                    let created_deepest_first: Vec<TrackedCgroupDir> =
                        created_shallow_to_deep.into_iter().rev().collect();
                    return Err((e, created_deepest_first));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if !cur.is_dir() {
                    let created_deepest_first: Vec<TrackedCgroupDir> =
                        created_shallow_to_deep.into_iter().rev().collect();
                    return Err((
                        format!(
                            "cgroup path {} exists and is not a directory",
                            cur.display()
                        ),
                        created_deepest_first,
                    ));
                }
            }
            Err(e) => {
                let created_deepest_first: Vec<TrackedCgroupDir> =
                    created_shallow_to_deep.into_iter().rev().collect();
                return Err((
                    cgroup_io_error("create cgroup dir", &cur, e),
                    created_deepest_first,
                ));
            }
        }
    }
    let created_deepest_first = created_shallow_to_deep.into_iter().rev().collect();
    Ok((cur, created_deepest_first))
}

#[cfg(test)]
fn create_cgroup_dirs_under(
    cgroup_root: &Path,
    rel: &str,
) -> Result<(PathBuf, Vec<TrackedCgroupDir>), String> {
    create_cgroup_dirs_under_with_hook(cgroup_root, rel, |_| Ok(())).map_err(|(e, _)| e)
}

fn cleanup_container_dir(
    state_root: &Path,
    state_dir: &Path,
    id: &str,
    overlay_merged: Option<&Path>,
    boot_id: &str,
    created_cgroups: &[TrackedCgroupDir],
) {
    let _state_lock = match StateLock::acquire(state_root) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "nilix-run: retaining container state because state lock failed: {}",
                e
            );
            return;
        }
    };
    if let Some(m) = overlay_merged {
        let _ = sys::umount_fs(m, MNT_DETACH);
    }
    if let Err(e) =
        remove_created_cgroups_with_retry(state_root, boot_id, Some(id), created_cgroups, &[])
    {
        eprintln!(
            "nilix-run: retaining container state for cgroup cleanup retry: {}",
            e
        );
        return;
    }
    let _ = fs::remove_dir_all(state_dir);
}

fn validate_container_id(id: &str) -> Result<(), String> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        || id.starts_with('.')
    {
        return Err(format!("invalid container id '{}'", id));
    }
    Ok(())
}

/// Atomically publish `state.json` via a sibling temp file + `rename(2)` so
/// concurrent readers never observe an empty or partially written state file.
fn write_state(state_dir: &Path, state: &ContainerState) -> Result<(), String> {
    let tmp = state_dir.join(format!(".state.json.tmp.{}", sys::pid()));
    let dst = state_dir.join("state.json");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| format!("open {}: {}", tmp.display(), e))?;
        f.write_all(format!("{}\n", state.to_json()).as_bytes())
            .map_err(|e| format!("write {}: {}", tmp.display(), e))?;
        f.flush()
            .map_err(|e| format!("flush {}: {}", tmp.display(), e))?;
    }
    fs::rename(&tmp, &dst).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {}: {}", tmp.display(), dst.display(), e)
    })
}

fn read_proc_cgroup_path(pid: i32) -> Result<String, String> {
    let path = format!("/proc/{}/cgroup", pid);
    let raw = fs::read_to_string(&path).map_err(|e| format!("read {}: {}", path, e))?;
    let first = raw
        .lines()
        .next()
        .ok_or_else(|| format!("{} is empty", path))?
        .trim();
    Ok(first.strip_prefix("0::").unwrap_or(first).to_string())
}

/// Keep the state lock from planning and recording each created directory
/// through PID migration so sibling teardown cannot remove the empty cgroup.
struct PreparedCgroup {
    procs: fs::File,
    lock: StateLock,
    procs_path: PathBuf,
    expected: String,
}

impl PreparedCgroup {
    fn close_in_child(self) {
        // LOCK_UN on the inherited open file description would unlock the
        // parent's lock. Close only this copy and let the parent unlock it.
        sys::close_raw(self.lock.fd);
        std::mem::forget(self.lock);
        // The child's copy of the cgroup.procs file closes on drop.
    }

    fn place(mut self, pid: i32) -> Result<String, String> {
        let payload = format!("{}\n", pid);
        self.procs
            .write_all(payload.as_bytes())
            .map_err(|e| cgroup_io_error(&format!("write pid {} to", pid), &self.procs_path, e))?;
        self.procs
            .flush()
            .map_err(|e| cgroup_io_error("flush", &self.procs_path, e))?;

        let observed = read_proc_cgroup_path(pid)?;
        if observed != self.expected {
            return Err(format!(
                "cgroup verification mismatch for pid {}: expected '{}', observed '{}'",
                pid, self.expected, observed
            ));
        }
        Ok(observed)
    }
}

fn open_cgroup_procs(path: &Path) -> io::Result<fs::File> {
    // Nilix cgroupfs rejects O_TRUNC on control files.
    OpenOptions::new().write(true).open(path)
}

/// Do the real mkdir and open before fork, without guessing delegation
/// from the launcher's UID or the mode bits on an ancestor directory.
fn prepare_cgroup_under(
    cgroup_root: &Path,
    cgroups_path: &str,
    state_root: &Path,
    state_dir: &Path,
    state: &mut ContainerState,
    open_procs: impl FnOnce(&Path) -> io::Result<fs::File>,
) -> Result<PreparedCgroup, String> {
    let rel = cgroups_path.trim_start_matches('/');
    if rel.is_empty()
        || rel
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == "..")
    {
        return Err(format!("invalid cgroupsPath '{}'", cgroups_path));
    }
    let lock = StateLock::acquire(state_root)?;
    state.planned_cgroup_dirs = plan_cgroup_dirs_under(cgroup_root, rel)?;
    if !state.planned_cgroup_dirs.is_empty() {
        write_state(state_dir, state).map_err(|e| format!("persist planned cgroup dirs: {}", e))?;
    }
    let (cg_dir, _) = create_cgroup_dirs_under_with_hook(cgroup_root, rel, |tracked| {
        // Keep even a partially-created hierarchy available to failure cleanup.
        state.created_cgroup_dirs.insert(0, tracked.clone());
        write_state(state_dir, state)
    })
    .map_err(|(e, _)| e)?;
    if !state.planned_cgroup_dirs.is_empty() {
        state.planned_cgroup_dirs.clear();
        write_state(state_dir, state)?;
    }
    let procs_path = cg_dir.join("cgroup.procs");
    let procs = open_procs(&procs_path).map_err(|e| cgroup_io_error("open", &procs_path, e))?;
    Ok(PreparedCgroup {
        procs,
        lock,
        procs_path,
        expected: format!("/{}", rel),
    })
}

/// Apply the OCI `process.user` credentials (`uid`, `gid`, `additionalGids`)
/// before `execve` only when the current credentials differ (avoiding
/// unnecessary `CAP_SETGID`/`CAP_SETUID` syscalls when credentials already
/// match), and verify the final credentials unconditionally.
fn apply_container_credentials(uid: u32, gid: u32, additional_gids: &[u32]) -> Result<(), String> {
    let cur_groups = sys::get_groups().map_err(|e| format!("getgroups() failed: {}", e))?;
    if cur_groups != additional_gids {
        sys::set_groups(additional_gids)
            .map_err(|e| format!("setgroups({:?}) failed: {}", additional_gids, e))?;
    }
    if sys::gid() != gid || sys::egid() != gid {
        sys::set_gid(gid).map_err(|e| format!("setgid({}) failed: {}", gid, e))?;
    }
    if sys::uid() != uid || sys::euid() != uid {
        sys::set_uid(uid).map_err(|e| format!("setuid({}) failed: {}", uid, e))?;
    }
    let final_uid = sys::uid();
    let final_euid = sys::euid();
    let final_gid = sys::gid();
    let final_egid = sys::egid();
    let final_groups = sys::get_groups().map_err(|e| format!("getgroups() failed: {}", e))?;
    if final_uid != uid
        || final_euid != uid
        || final_gid != gid
        || final_egid != gid
        || final_groups != additional_gids
    {
        return Err(format!(
            "container credentials mismatch: requested uid={} gid={} groups={:?}, effective uid={}/{} gid={}/{} groups={:?}",
            uid, gid, additional_gids, final_uid, final_euid, final_gid, final_egid, final_groups
        ));
    }
    Ok(())
}

/// Atomically publish a new container ID directory together with its initial
/// `state.json` recovery record. Caller must hold `StateLock` on `state_root`.
/// Because `state.json` is written inside a private dot-prefixed staging
/// directory before `rename(2)`, an interrupted launcher can never leave an
/// unrecoverable empty `<id>` directory blocking future runs or deletes.
fn publish_initial_state_dir(
    state_root: &Path,
    id: &str,
    state: &ContainerState,
) -> Result<PathBuf, String> {
    fs::create_dir_all(state_root).map_err(|e| format!("mkdir {}: {}", state_root.display(), e))?;
    let final_dir = state_root.join(id);
    if final_dir.exists() {
        return Err(format!("container '{}' already exists", id));
    }
    let staging = state_root.join(format!(".creating.{}.{}", id, sys::pid()));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir(&staging).map_err(|e| format!("mkdir {}: {}", staging.display(), e))?;
    if let Err(e) = write_state(&staging, state) {
        let _ = fs::remove_dir_all(&staging);
        return Err(e);
    }
    if let Err(e) = fs::rename(&staging, &final_dir) {
        let _ = fs::remove_dir_all(&staging);
        return Err(if final_dir.exists() {
            format!("container '{}' already exists", id)
        } else {
            format!(
                "rename {} -> {}: {}",
                staging.display(),
                final_dir.display(),
                e
            )
        });
    }
    Ok(final_dir)
}

#[derive(Debug, Default)]
struct DeletableCgroups {
    confirmed: Vec<TrackedCgroupDir>,
    legacy_unverified: Vec<String>,
}

fn check_deletable_state(state_dir: &Path, id: &str) -> Result<DeletableCgroups, String> {
    let st_path = state_dir.join("state.json");
    let raw = fs::read_to_string(&st_path).map_err(|_| {
        format!(
            "container '{}' state is initializing or unreadable; refusing delete",
            id
        )
    })?;
    let v = parse_json(&raw).map_err(|_| {
        format!(
            "container '{}' state.json is malformed or incomplete; refusing delete",
            id
        )
    })?;
    let status = v.get("status").and_then(JsonValue::as_str).unwrap_or("");
    let recorded_boot_id = v.get("bootId").and_then(JsonValue::as_str).unwrap_or("");
    let recorded_pid_ns = v.get("pidNs").and_then(JsonValue::as_str).unwrap_or("");
    let pid = v.get("pid").and_then(JsonValue::as_i64).unwrap_or(0) as i32;
    let pid_start_time = parse_u64_field(&v, "pidStartTime");
    let launcher_pid = v
        .get("launcherPid")
        .and_then(JsonValue::as_i64)
        .unwrap_or(0) as i32;
    let launcher_start_time = parse_u64_field(&v, "launcherStartTime");
    // Confirmed `createdCgroupDirs` objects (bound to `(dev, ino)`) are eligible
    // for automatic removal. Legacy string-only `createdCgroupDirs` from an
    // earlier runtime release are retained as unverified recovery entries in
    // `.pending_cgroups` before removing container state. Unconfirmed
    // `plannedCgroupDirs` whose paths still exist (or fail lookup) retain state.
    let mut created_cgroups: Vec<TrackedCgroupDir> = Vec::new();
    let mut legacy_created_cgroups: Vec<String> = Vec::new();
    if let Some(arr) = v.get("createdCgroupDirs").and_then(JsonValue::as_array) {
        for item in arr {
            if let Some(tracked) = TrackedCgroupDir::from_json_value(item) {
                created_cgroups.push(tracked);
            } else if let Some(s) = item.as_str() {
                legacy_created_cgroups.push(s.to_string());
            }
        }
    }
    let planned_cgroups: Vec<String> = v
        .get("plannedCgroupDirs")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();

    let current_boot_id = read_boot_id().ok();
    let boot_matches_current = !recorded_boot_id.is_empty()
        && current_boot_id
            .as_deref()
            .is_some_and(|cur| cur == recorded_boot_id);
    let from_prior_boot = !recorded_boot_id.is_empty()
        && current_boot_id
            .as_deref()
            .is_some_and(|cur| cur != recorded_boot_id);

    // If the record belongs to the current boot (or boot ID is unavailable),
    // verify that we are in the launcher's PID namespace before probing PIDs
    // or authorizing cleanup — another PID namespace would see ESRCH for live
    // container processes.
    if !from_prior_boot {
        if (!created_cgroups.is_empty()
            || !legacy_created_cgroups.is_empty()
            || !planned_cgroups.is_empty())
            && current_boot_id.is_none()
        {
            return Err(format!(
                "container '{}' has tracked cgroups but kernel boot_id is unreadable; refusing delete",
                id
            ));
        }
        if status != "stopped" || pid > 0 || launcher_pid > 0 {
            let current_pid_ns = read_pid_ns_id().map_err(|e| {
                format!(
                    "container '{}' cannot verify PID namespace ({}); refusing delete",
                    id, e
                )
            })?;
            if recorded_pid_ns.is_empty() || recorded_pid_ns != current_pid_ns {
                return Err(format!(
                    "container '{}' PID namespace '{}' does not match caller '{}'; refusing delete",
                    id, recorded_pid_ns, current_pid_ns
                ));
            }
        }
    }

    // Only authorize cgroup directory removal when the record belongs to the
    // current boot; prior-boot records must never touch current-boot cgroups.
    let cgroups_to_remove = if boot_matches_current {
        DeletableCgroups {
            confirmed: created_cgroups,
            legacy_unverified: legacy_created_cgroups,
        }
    } else {
        DeletableCgroups::default()
    };

    if boot_matches_current && !planned_cgroups.is_empty() {
        let confirmed_paths: HashSet<&str> = cgroups_to_remove
            .confirmed
            .iter()
            .map(|c| c.path.as_str())
            .collect();
        let mut unresolved_existing: Vec<String> = Vec::new();
        for p in &planned_cgroups {
            if confirmed_paths.contains(p.as_str()) {
                continue;
            }
            match path_exists_checked(Path::new(p)) {
                Ok(false) => {}
                Ok(true) => unresolved_existing.push(p.clone()),
                Err(e) => unresolved_existing.push(format!("{} ({})", p, e)),
            }
        }
        if !unresolved_existing.is_empty() {
            return Err(format!(
                "container '{}' has unresolved planned cgroup dir(s) without confirmed ownership ({}); retaining state for manual recovery",
                id,
                unresolved_existing.join(", ")
            ));
        }
    }

    let (child_alive, launcher_alive) = if from_prior_boot {
        (false, false)
    } else {
        (
            is_process_identity_alive(pid, pid_start_time)?,
            is_process_identity_alive(launcher_pid, launcher_start_time)?,
        )
    };

    match status {
        "stopped" => {
            if child_alive || launcher_alive {
                return Err(format!(
                    "container '{}' is still tearing down (pid={}, launcher_pid={})",
                    id, pid, launcher_pid
                ));
            }
            Ok(cgroups_to_remove)
        }
        "creating" => {
            if !from_prior_boot && (launcher_alive || launcher_pid <= 0) {
                return Err(format!(
                    "container '{}' is still creating (launcher_pid={})",
                    id, launcher_pid
                ));
            }
            Ok(cgroups_to_remove)
        }
        "running" => {
            if child_alive || launcher_alive {
                return Err(format!(
                    "container '{}' is still active (status={}, pid={}, launcher_pid={})",
                    id, status, pid, launcher_pid
                ));
            }
            Ok(cgroups_to_remove)
        }
        other => Err(format!(
            "container '{}' has unknown status '{}'; refusing delete",
            id, other
        )),
    }
}

/// Provision the OCI Linux default devices (`/dev/null`, `/dev/zero`,
/// `/dev/full`, `/dev/random`, `/dev/urandom`, `/dev/tty`) inside a fresh
/// container-private `tmpfs` mounted at `<rootfs>/dev` before `chroot`.
/// Caller must have unshared `CLONE_NEWNS` and applied `MS_REC | MS_PRIVATE`.
fn setup_container_default_devices(rootfs: &Path) -> Result<(), String> {
    let dev_dir = rootfs.join("dev");
    match fs::symlink_metadata(&dev_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err("refusing to mount container /dev on symlink".to_string());
            }
            if !meta.is_dir() {
                return Err("refusing to mount container /dev on non-directory".to_string());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&dev_dir)
                .map_err(|err| format!("mkdir {}: {}", dev_dir.display(), err))?;
        }
        Err(e) => return Err(format!("lstat {}: {}", dev_dir.display(), e)),
    }
    sys::mount_fs("tmpfs", &dev_dir, "tmpfs", MS_NOSUID | MS_NOEXEC, None)
        .map_err(|e| format!("mount tmpfs on {}: {}", dev_dir.display(), e))?;
    for dev_name in ["null", "zero", "full", "random", "urandom", "tty"] {
        let host_dev = format!("/dev/{}", dev_name);
        let ctr_dev = dev_dir.join(dev_name);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&ctr_dev)
            .map_err(|e| format!("create device mount point {}: {}", ctr_dev.display(), e))?;
        sys::mount_fs(&host_dev, &ctr_dev, "", MS_BIND, None)
            .map_err(|e| format!("bind-mount {} -> {}: {}", host_dev, ctr_dev.display(), e))?;
    }
    Ok(())
}

fn mount_container_proc_if_real_dir() -> Result<(), String> {
    let proc_path = Path::new("/proc");
    let meta = match fs::symlink_metadata(proc_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("lstat /proc: {}", e)),
    };
    if meta.file_type().is_symlink() {
        return Err("refusing to mount procfs on symlinked /proc".to_string());
    }
    if !meta.is_dir() {
        return Err("refusing to mount procfs on non-directory /proc".to_string());
    }
    sys::mount_fs(
        "proc",
        proc_path,
        "proc",
        MS_NOSUID | MS_NODEV | MS_NOEXEC,
        None,
    )
    .map_err(|e| format!("mount proc on /proc: {}", e))
}

fn cmd_run(
    state_root: &Path,
    bundle: &Path,
    id: &str,
    keep_state: bool,
    force_overlay: bool,
) -> i32 {
    if let Err(e) = validate_container_id(id) {
        eprintln!("nilix-run: {}", e);
        return 2;
    }

    let bundle_abs = fs::canonicalize(bundle).unwrap_or_else(|_| bundle.to_path_buf());
    let config_path = bundle_abs.join("config.json");
    let config_str = match fs::read_to_string(&config_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("nilix-run: cannot read {}: {}", config_path.display(), e);
            return 1;
        }
    };
    let spec = match OciSpec::parse(&config_str) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("nilix-run: invalid config.json: {}", e);
            return 1;
        }
    };

    let boot_id = match read_boot_id() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("nilix-run: cannot read kernel boot_id: {}", e);
            return 1;
        }
    };
    let pid_ns = match read_pid_ns_id() {
        Ok(ns) => ns,
        Err(e) => {
            eprintln!("nilix-run: cannot read launcher PID namespace: {}", e);
            return 1;
        }
    };

    let launcher_pid = sys::pid();
    let launcher_start_time = match read_proc_stat_starttime(launcher_pid) {
        Ok(st) if st > 0 => st,
        Ok(_) => {
            eprintln!(
                "nilix-run: /proc/{}/stat reported zero starttime; kernel process identity unavailable",
                launcher_pid
            );
            return 1;
        }
        Err(e) => {
            eprintln!("nilix-run: cannot read launcher process identity: {}", e);
            return 1;
        }
    };

    let hostname = spec.hostname.clone().unwrap_or_else(|| id.to_string());
    let mut state = ContainerState {
        oci_version: spec.oci_version.clone(),
        id: id.to_string(),
        status: "creating".to_string(),
        boot_id,
        pid_ns,
        pid: 0,
        pid_start_time: 0,
        launcher_pid,
        launcher_start_time,
        bundle: bundle_abs.display().to_string(),
        hostname: hostname.clone(),
        planned_cgroup_dirs: Vec::new(),
        created_cgroup_dirs: Vec::new(),
    };
    let state_dir = {
        let _state_lock = match StateLock::acquire(state_root) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("nilix-run: {}", e);
                return 1;
            }
        };
        reconcile_pending_cgroups_locked_best_effort(state_root, &state.boot_id);
        match publish_initial_state_dir(state_root, id, &state) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("nilix-run: {}", e);
                return 1;
            }
        }
    };

    // Always resolve `root.path` from `config.json` first. When overlayfs
    // layering is requested (via `--overlay` or `org.nilix.rootfs.overlay`),
    // mount that configured root tree as `lowerdir` with per-container
    // upper/work layers so writes never mutate the shared base image.
    let configured_root = if spec.root_path.is_absolute() {
        spec.root_path.clone()
    } else {
        bundle_abs.join(&spec.root_path)
    };
    if !configured_root.is_dir() {
        eprintln!(
            "nilix-run: configured root.path '{}' does not exist",
            configured_root.display()
        );
        cleanup_container_dir(state_root, &state_dir, id, None, &state.boot_id, &[]);
        return 1;
    }

    let mut overlay_merged: Option<PathBuf> = None;
    let effective_rootfs = if force_overlay || spec.use_overlay {
        let upper = state_dir.join("upper");
        let work = state_dir.join("work");
        let merged = state_dir.join("merged");
        for d in [&upper, &work, &merged] {
            if let Err(e) = fs::create_dir_all(d) {
                eprintln!("nilix-run: mkdir {}: {}", d.display(), e);
                cleanup_container_dir(state_root, &state_dir, id, None, &state.boot_id, &[]);
                return 1;
            }
        }
        let opts = format!(
            "lowerdir={},upperdir={},workdir={}",
            configured_root.display(),
            upper.display(),
            work.display()
        );
        if let Err(e) = sys::mount_fs("overlay", &merged, "overlay", 0, Some(&opts)) {
            eprintln!("nilix-run: overlayfs mount failed: {}", e);
            cleanup_container_dir(state_root, &state_dir, id, None, &state.boot_id, &[]);
            return 1;
        }
        overlay_merged = Some(merged.clone());
        merged
    } else {
        configured_root
    };

    // Keep SIGPIPE ignored in the launcher during container execution so a
    // premature child exit closing `sync_r` surfaces as `BrokenPipe` on
    // `sync_w` (allowing full reap + cleanup) instead of killing the launcher.
    let _ = sys::ignore_signal(SIGPIPE);

    // Create a synchronization pipe so the launcher places the child into its
    // configured cgroup BEFORE the child calls `unshare(CLONE_NEWCGROUP)`. That
    // way the child's new cgroup namespace is rooted at the container's cgroup
    // (`0::/` inside the container) while the launcher verifies named membership.
    let (sync_r, sync_w) = match sys::create_pipe() {
        Ok(fds) => fds,
        Err(e) => {
            eprintln!("nilix-run: pipe failed: {}", e);
            cleanup_container_dir(
                state_root,
                &state_dir,
                id,
                overlay_merged.as_deref(),
                &state.boot_id,
                &[],
            );
            return 1;
        }
    };

    let prepared_cgroup = if let Some(cg) = &spec.cgroups_path {
        match prepare_cgroup_under(
            Path::new(CGROUP_FS_ROOT),
            cg,
            state_root,
            &state_dir,
            &mut state,
            open_cgroup_procs,
        ) {
            Ok(prepared) => Some(prepared),
            Err(e) => {
                sys::close_raw(sync_r);
                sys::close_raw(sync_w);
                eprintln!("nilix-run: cgroup placement failed: {}", e);
                cleanup_container_dir(
                    state_root,
                    &state_dir,
                    id,
                    overlay_merged.as_deref(),
                    &state.boot_id,
                    &state.created_cgroup_dirs,
                );
                return 1;
            }
        }
    } else {
        None
    };

    // Honor the OCI spec's requested namespaces so bundles omitting `mount`
    // inherit the launcher's mount namespace without altering it.
    let ns_flags = spec.unshare_flags();
    let fork_res = unsafe { sys::fork_process() };
    let child_pid = match fork_res {
        Ok(0) => {
            if let Some(prepared) = prepared_cgroup {
                prepared.close_in_child();
            }
            sys::close_raw(sync_w);
            let mut token = [0u8; 1];
            let mut sync_file = unsafe { fs::File::from_raw_fd(sync_r) };
            let read_ok = sync_file.read_exact(&mut token).is_ok() && token[0] == 1;
            drop(sync_file);
            if !read_ok {
                sys::exit_now(125);
            }

            // Close every inherited descriptor above stderr before entering the
            // container rootfs/namespaces so host files lacking FD_CLOEXEC can
            // never leak into the container process. Fail closed on error.
            if let Err(e) = sys::close_fds_above(2) {
                eprintln!("nilix-run: close inherited fds failed: {}", e);
                sys::exit_now(125);
            }

            if ns_flags != 0 {
                if let Err(e) = sys::unshare_namespaces(ns_flags) {
                    eprintln!("nilix-run: unshare({:#x}) failed: {}", ns_flags, e);
                    sys::exit_now(125);
                }
            }
            if (ns_flags & CLONE_NEWNS) != 0 {
                // Break any shared peer propagation inherited from the launcher
                // before mounting container-private filesystems such as `/dev` and `/proc`.
                if let Err(e) = sys::mount_fs("", Path::new("/"), "", MS_REC | MS_PRIVATE, None) {
                    eprintln!("nilix-run: make / rprivate failed: {}", e);
                    sys::exit_now(125);
                }
                if let Err(e) = setup_container_default_devices(&effective_rootfs) {
                    eprintln!("nilix-run: {}", e);
                    sys::exit_now(125);
                }
            }
            if (ns_flags & CLONE_NEWUTS) != 0 {
                if let Err(e) = sys::set_hostname(&hostname) {
                    eprintln!("nilix-run: sethostname({}) failed: {}", hostname, e);
                    sys::exit_now(125);
                }
            }
            if let Err(e) = sys::chroot_dir(&effective_rootfs) {
                eprintln!(
                    "nilix-run: chroot({}) failed: {}",
                    effective_rootfs.display(),
                    e
                );
                sys::exit_now(125);
            }
            // Mount procfs only when the container has its own isolated, private
            // mount namespace so mounts cannot leak into the launcher's namespace.
            if (ns_flags & CLONE_NEWNS) != 0 {
                if let Err(e) = mount_container_proc_if_real_dir() {
                    eprintln!("nilix-run: {}", e);
                    sys::exit_now(125);
                }
            }
            if let Err(e) = env::set_current_dir(&spec.cwd) {
                eprintln!("nilix-run: chdir({}) failed: {}", spec.cwd, e);
                sys::exit_now(125);
            }
            if let Err(e) = apply_container_credentials(spec.uid, spec.gid, &spec.additional_gids) {
                eprintln!("nilix-run: {}", e);
                sys::exit_now(125);
            }
            let _ = sys::reset_sigpipe();
            let (code, msg) = exec_container_command(&spec.args, &spec.env);
            eprintln!("nilix-run: {}", msg);
            sys::exit_now(code);
        }
        Ok(pid) => {
            sys::close_raw(sync_r);
            pid
        }
        Err(e) => {
            sys::close_raw(sync_r);
            sys::close_raw(sync_w);
            eprintln!("nilix-run: fork failed: {}", e);
            drop(prepared_cgroup);
            cleanup_container_dir(
                state_root,
                &state_dir,
                id,
                overlay_merged.as_deref(),
                &state.boot_id,
                &state.created_cgroup_dirs,
            );
            return 1;
        }
    };

    // The child stays blocked until the kernel accepts and verifies migration.
    if let Some(prepared) = prepared_cgroup {
        match prepared.place(child_pid) {
            Ok(host_cg) => {
                let _ = writeln!(
                    io::stdout(),
                    "[nilix-run] cgroup_host_view={} pid={}",
                    host_cg,
                    child_pid
                );
            }
            Err(e) => {
                eprintln!("nilix-run: cgroup placement failed: {}", e);
                sys::close_raw(sync_w);
                let _ = sys::send_signal(child_pid, SIGKILL);
                let _ = sys::waitpid_blocking(child_pid);
                cleanup_container_dir(
                    state_root,
                    &state_dir,
                    id,
                    overlay_merged.as_deref(),
                    &state.boot_id,
                    &state.created_cgroup_dirs,
                );
                return 1;
            }
        }
    }

    let child_start_time = match read_proc_stat_starttime(child_pid) {
        Ok(st) if st > 0 => st,
        Ok(_) => {
            eprintln!(
                "nilix-run: /proc/{}/stat reported zero starttime; refusing unverified launch",
                child_pid
            );
            sys::close_raw(sync_w);
            let _ = sys::send_signal(child_pid, SIGKILL);
            let _ = sys::waitpid_blocking(child_pid);
            cleanup_container_dir(
                state_root,
                &state_dir,
                id,
                overlay_merged.as_deref(),
                &state.boot_id,
                &state.created_cgroup_dirs,
            );
            return 1;
        }
        Err(e) => {
            eprintln!(
                "nilix-run: failed to record child process identity for pid {}: {}",
                child_pid, e
            );
            sys::close_raw(sync_w);
            let _ = sys::send_signal(child_pid, SIGKILL);
            let _ = sys::waitpid_blocking(child_pid);
            cleanup_container_dir(
                state_root,
                &state_dir,
                id,
                overlay_merged.as_deref(),
                &state.boot_id,
                &state.created_cgroup_dirs,
            );
            return 1;
        }
    };

    state.status = "running".to_string();
    state.pid = child_pid;
    state.pid_start_time = child_start_time;
    if let Err(e) = write_state(&state_dir, &state) {
        eprintln!("nilix-run: failed to publish running state: {}", e);
        sys::close_raw(sync_w);
        let _ = sys::send_signal(child_pid, SIGKILL);
        let _ = sys::waitpid_blocking(child_pid);
        cleanup_container_dir(
            state_root,
            &state_dir,
            id,
            overlay_merged.as_deref(),
            &state.boot_id,
            &state.created_cgroup_dirs,
        );
        return 1;
    }

    let handoff_res = {
        let mut sync_file = unsafe { fs::File::from_raw_fd(sync_w) };
        sync_file.write_all(&[1u8]).and_then(|()| sync_file.flush())
    };
    if let Err(e) = handoff_res {
        eprintln!("nilix-run: failed to release container child: {}", e);
        let _ = sys::send_signal(child_pid, SIGKILL);
        let _ = sys::waitpid_blocking(child_pid);
        cleanup_container_dir(
            state_root,
            &state_dir,
            id,
            overlay_merged.as_deref(),
            &state.boot_id,
            &state.created_cgroup_dirs,
        );
        return 1;
    }

    let mut exit_code = match sys::waitpid_blocking(child_pid) {
        Ok((_, outcome)) => outcome.exit_code(),
        Err(e) => {
            eprintln!("nilix-run: waitpid({}) failed: {}", child_pid, e);
            1
        }
    };

    // Retain ownership of the container ID reservation (`launcher_pid` still set)
    // and require the state-root lock throughout teardown so a concurrent
    // `delete` or `run` cannot race with overlay unmount, `.pending_cgroups`
    // updates, or directory removal.
    match StateLock::acquire(state_root) {
        Ok(_state_lock) => {
            if let Some(ref m) = overlay_merged {
                let _ = sys::umount_fs(m, MNT_DETACH);
            }
            if keep_state {
                state.status = "stopped".to_string();
                state.pid = 0;
                state.pid_start_time = 0;
                state.launcher_pid = 0;
                state.launcher_start_time = 0;
                if let Err(e) = write_state(&state_dir, &state) {
                    eprintln!("nilix-run: failed to publish stopped state: {}", e);
                    if exit_code == 0 {
                        exit_code = 1;
                    }
                }
                reconcile_pending_cgroups_locked_best_effort(state_root, &state.boot_id);
            } else {
                match remove_created_cgroups_with_retry(
                    state_root,
                    &state.boot_id,
                    Some(id),
                    &state.created_cgroup_dirs,
                    &[],
                ) {
                    Ok(()) => {
                        let _ = fs::remove_dir_all(&state_dir);
                    }
                    Err(e) => {
                        eprintln!(
                            "nilix-run: failed to persist pending cgroup cleanup (retaining state for retry): {}",
                            e
                        );
                        state.status = "stopped".to_string();
                        state.pid = 0;
                        state.pid_start_time = 0;
                        state.launcher_pid = 0;
                        state.launcher_start_time = 0;
                        let _ = write_state(&state_dir, &state);
                        if exit_code == 0 {
                            exit_code = 1;
                        }
                    }
                }
            }
        }
        Err(e) => {
            eprintln!(
                "nilix-run: failed to acquire state lock during teardown (retaining state for recovery): {}",
                e
            );
            if exit_code == 0 {
                exit_code = 1;
            }
        }
    }

    exit_code
}

fn cmd_state(state_root: &Path, id: &str) -> i32 {
    if let Err(e) = validate_container_id(id) {
        eprintln!("nilix-run: {}", e);
        return 2;
    }
    reconcile_pending_cgroups_best_effort(state_root);
    let path = state_root.join(id).join("state.json");
    match fs::read_to_string(&path) {
        Ok(s) => {
            print!("{}", s);
            0
        }
        Err(e) => {
            eprintln!("nilix-run: {}: {}", path.display(), e);
            1
        }
    }
}

fn cmd_list(state_root: &Path) -> i32 {
    reconcile_pending_cgroups_best_effort(state_root);
    println!("{:<16} {:<10} {:<8} BUNDLE", "ID", "STATUS", "PID");
    let entries = match fs::read_dir(state_root) {
        Ok(e) => e,
        Err(_) => return 0,
    };
    let mut ids: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    ids.sort();
    for dir in ids {
        if dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with('.'))
        {
            continue;
        }
        let st_path = dir.join("state.json");
        if let Ok(raw) = fs::read_to_string(&st_path) {
            if let Ok(v) = parse_json(&raw) {
                let id = v.get("id").and_then(JsonValue::as_str).unwrap_or("-");
                let status = v.get("status").and_then(JsonValue::as_str).unwrap_or("-");
                let pid = v.get("pid").and_then(JsonValue::as_i64).unwrap_or(0);
                let bundle = v.get("bundle").and_then(JsonValue::as_str).unwrap_or("-");
                println!("{:<16} {:<10} {:<8} {}", id, status, pid, bundle);
            }
        }
    }
    0
}

fn cmd_kill(state_root: &Path, id: &str, sig_str: Option<&str>) -> i32 {
    if let Err(e) = validate_container_id(id) {
        eprintln!("nilix-run: {}", e);
        return 2;
    }
    let sig = match parse_signal(sig_str) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("nilix-run: {}", e);
            return 2;
        }
    };
    reconcile_pending_cgroups_best_effort(state_root);
    let path = state_root.join(id).join("state.json");
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("nilix-run: {}: {}", path.display(), e);
            return 1;
        }
    };
    let v = match parse_json(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("nilix-run: bad state.json: {}", e);
            return 1;
        }
    };
    let status = v.get("status").and_then(JsonValue::as_str).unwrap_or("");
    if status != "running" {
        eprintln!(
            "nilix-run: container '{}' is not running (status={})",
            id, status
        );
        return 1;
    }
    let pid = v.get("pid").and_then(JsonValue::as_i64).unwrap_or(0) as i32;
    if pid <= 0 {
        eprintln!("nilix-run: container '{}' is not running", id);
        return 1;
    }
    let Some(pid_start_time) = parse_u64_field(&v, "pidStartTime") else {
        eprintln!(
            "nilix-run: container '{}' state missing pidStartTime; refusing to signal",
            id
        );
        return 1;
    };
    let recorded_boot_id = v.get("bootId").and_then(JsonValue::as_str).unwrap_or("");
    let recorded_pid_ns = v.get("pidNs").and_then(JsonValue::as_str).unwrap_or("");
    let current_boot_id = match read_boot_id() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("nilix-run: cannot read kernel boot_id: {}", e);
            return 1;
        }
    };
    let current_pid_ns = match read_pid_ns_id() {
        Ok(ns) => ns,
        Err(e) => {
            eprintln!("nilix-run: cannot read caller PID namespace: {}", e);
            return 1;
        }
    };
    match signal_verified_process(
        pid,
        recorded_boot_id,
        &current_boot_id,
        recorded_pid_ns,
        &current_pid_ns,
        pid_start_time,
        sig,
    ) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("nilix-run: {}", e);
            1
        }
    }
}

fn cmd_delete(state_root: &Path, id: &str) -> i32 {
    if let Err(e) = validate_container_id(id) {
        eprintln!("nilix-run: {}", e);
        return 2;
    }
    let _state_lock = match StateLock::acquire(state_root) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("nilix-run: {}", e);
            return 1;
        }
    };
    let dir = state_root.join(id);
    if !dir.exists() {
        if let Ok(current_boot_id) = read_boot_id() {
            reconcile_pending_cgroups_locked_best_effort(state_root, &current_boot_id);
        }
        eprintln!("nilix-run: container '{}' does not exist", id);
        return 1;
    }
    let created_cgroups = match check_deletable_state(&dir, id) {
        Ok(cg) => cg,
        Err(e) => {
            eprintln!("nilix-run: {}", e);
            return 1;
        }
    };
    // Limit launcher cleanup strictly to the overlay mount the launcher created.
    // Container `/proc` is mounted exclusively inside the child's private mount
    // namespace and must never be unmounted from the launcher's namespace.
    let merged = dir.join("merged");
    if let Ok(meta) = fs::symlink_metadata(&merged) {
        if meta.is_dir() && !meta.file_type().is_symlink() {
            let _ = sys::umount_fs(&merged, MNT_DETACH);
        }
    }
    if !created_cgroups.confirmed.is_empty() || !created_cgroups.legacy_unverified.is_empty() {
        let current_boot_id = match read_boot_id() {
            Ok(b) => b,
            Err(e) => {
                eprintln!(
                    "nilix-run: cannot read kernel boot_id to clean up cgroups (retaining state): {}",
                    e
                );
                return 1;
            }
        };
        if let Err(e) = remove_created_cgroups_with_retry(
            state_root,
            &current_boot_id,
            Some(id),
            &created_cgroups.confirmed,
            &created_cgroups.legacy_unverified,
        ) {
            eprintln!(
                "nilix-run: cannot clean up or persist busy cgroups (retaining state): {}",
                e
            );
            return 1;
        }
    } else if let Ok(current_boot_id) = read_boot_id() {
        reconcile_pending_cgroups_locked_best_effort(state_root, &current_boot_id);
    }
    match fs::remove_dir_all(&dir) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("nilix-run: delete {}: {}", id, e);
            1
        }
    }
}

fn cmd_spec(out_path: &Path) -> i32 {
    let template = r#"{
  "ociVersion": "1.0.2",
  "hostname": "nilix-container",
  "process": {
    "args": ["/bin/sh"],
    "env": [
      "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
      "TERM=vt100"
    ],
    "cwd": "/"
  },
  "root": {
    "path": "rootfs",
    "readonly": false
  },
  "linux": {
    "rootfsPropagation": "private",
    "namespaces": [
      { "type": "mount" },
      { "type": "uts" },
      { "type": "ipc" },
      { "type": "cgroup" }
    ],
    "cgroupsPath": "/nilix-containers"
  }
}
"#;
    match fs::write(out_path, template) {
        Ok(()) => {
            println!("wrote OCI spec to {}", out_path.display());
            0
        }
        Err(e) => {
            eprintln!("nilix-run: write {}: {}", out_path.display(), e);
            1
        }
    }
}

fn print_usage() {
    println!(
        "Usage: nilix-run [--root STATE_DIR] <command> [args]\n\
         \n\
         Commands:\n\
           run --bundle DIR [--keep] [--overlay] <id>  Run an OCI bundle container\n\
           state <id>                       Print OCI state.json for a container\n\
           list                             List tracked containers\n\
           kill <id> [SIGNAL]               Send a signal to a running container\n\
           delete <id>                      Remove a stopped container's state\n\
           spec [PATH]                      Generate a default OCI config.json"
    );
}

fn main() {
    let _ = sys::reset_sigpipe();
    let args: Vec<String> = env::args().collect();
    let mut state_root = PathBuf::from(DEFAULT_STATE_ROOT);
    let mut idx = 1;

    while idx < args.len() {
        match args[idx].as_str() {
            "--root" => {
                idx += 1;
                if let Some(p) = args.get(idx) {
                    state_root = PathBuf::from(p);
                } else {
                    eprintln!("nilix-run: --root requires a path");
                    std::process::exit(2);
                }
                idx += 1;
            }
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            _ => break,
        }
    }

    let Some(cmd) = args.get(idx).map(|s| s.as_str()) else {
        print_usage();
        std::process::exit(2);
    };

    let code = match cmd {
        "run" => {
            let mut bundle = PathBuf::from(".");
            let mut keep = false;
            let mut overlay = false;
            let mut id: Option<String> = None;
            let mut i = idx + 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--bundle" | "-b" => {
                        i += 1;
                        if let Some(b) = args.get(i) {
                            bundle = PathBuf::from(b);
                        } else {
                            eprintln!("nilix-run: --bundle requires a path");
                            std::process::exit(2);
                        }
                    }
                    "--keep" => keep = true,
                    "--overlay" => overlay = true,
                    other => id = Some(other.to_string()),
                }
                i += 1;
            }
            match id {
                Some(cid) => cmd_run(&state_root, &bundle, &cid, keep, overlay),
                None => {
                    eprintln!("nilix-run: run requires <id>");
                    2
                }
            }
        }
        "state" => match args.get(idx + 1) {
            Some(cid) => cmd_state(&state_root, cid),
            None => {
                eprintln!("nilix-run: state requires <id>");
                2
            }
        },
        "list" => cmd_list(&state_root),
        "kill" => match args.get(idx + 1) {
            Some(cid) => cmd_kill(&state_root, cid, args.get(idx + 2).map(|s| s.as_str())),
            None => {
                eprintln!("nilix-run: kill requires <id>");
                2
            }
        },
        "delete" => match args.get(idx + 1) {
            Some(cid) => cmd_delete(&state_root, cid),
            None => {
                eprintln!("nilix-run: delete requires <id>");
                2
            }
        },
        "spec" => {
            let path = args
                .get(idx + 1)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("config.json"));
            cmd_spec(&path)
        }
        other => {
            eprintln!("nilix-run: unknown command '{}'", other);
            print_usage();
            2
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_oci_spec_and_flags() {
        let json = r#"{
            "ociVersion": "1.0.2",
            "hostname": "demo-ctr",
            "process": {
                "args": ["/bin/busybox", "sh", "-c", "uname -n"],
                "env": ["PATH=/bin"],
                "cwd": "/tmp"
            },
            "root": { "path": "rootfs", "readonly": false },
            "linux": {
                "namespaces": [
                    { "type": "uts" },
                    { "type": "ipc" },
                    { "type": "cgroup" }
                ],
                "cgroupsPath": "/ctr/demo"
            }
        }"#;
        let spec = OciSpec::parse(json).unwrap();
        assert_eq!(spec.hostname.as_deref(), Some("demo-ctr"));
        assert_eq!(spec.cwd, "/tmp");
        assert!(!spec.root_readonly);
        assert_eq!(
            spec.unshare_flags(),
            CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWCGROUP
        );
        assert_eq!(spec.cgroups_path.as_deref(), Some("/ctr/demo"));
    }

    #[test]
    fn test_oci_terminal_and_console_size() {
        let parse = |fields: &str| {
            OciSpec::parse(&format!(
                r#"{{"process":{{"args":["/bin/sh"]{fields}}},"root":{{"path":"rootfs"}}}}"#
            ))
        };
        let inherited = parse("").unwrap();
        assert_eq!(parse(r#","terminal":false"#).unwrap(), inherited);
        assert_eq!(
            parse(r#","terminal":null,"consoleSize":null"#).unwrap(),
            inherited
        );
        for (fields, expected) in [
            (r#","terminal":true"#, "unsupported process.terminal=true"),
            (
                r#","terminal":"false""#,
                "process.terminal must be a boolean",
            ),
            (r#","terminal":0"#, "process.terminal must be a boolean"),
            (
                r#","consoleSize":{"height":24,"width":80}"#,
                "unsupported process.consoleSize",
            ),
            (
                r#","terminal":false,"consoleSize":{}"#,
                "unsupported process.consoleSize",
            ),
            (r#","consoleSize":false"#, "unsupported process.consoleSize"),
        ] {
            let err = parse(fields).unwrap_err();
            assert!(err.contains(expected), "{fields}: {err}");
        }
    }

    #[test]
    fn test_oci_namespace_subset() {
        for ty in ["pid", "user", "time"] {
            let json = format!(
                r#"{{"process":{{"args":["/bin/sh"]}},"linux":{{"namespaces":[{{"type":"{ty}"}}]}}}}"#
            );
            let err = OciSpec::parse(&json).unwrap_err();
            assert!(err.contains(&format!("unsupported linux namespace type '{ty}'")));
            assert!(err.contains("uts, ipc, cgroup, mount, network"), "{err}");
        }
        let spec = OciSpec::parse(
            r#"{
            "process":{"args":["/bin/sh"]},
            "linux":{"namespaces":[{"type":"uts"},{"type":"ipc"},{"type":"cgroup"},
                                    {"type":"mount"},{"type":"network"}]}
        }"#,
        )
        .unwrap();
        assert_eq!(
            spec.unshare_flags(),
            CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWCGROUP | CLONE_NEWNS | CLONE_NEWNET
        );
    }

    #[test]
    fn test_rejects_unenforced_isolation_settings() {
        let ro_root = r#"{
            "process": { "args": ["/bin/sh"] },
            "root": { "path": "rootfs", "readonly": true }
        }"#;
        assert!(OciSpec::parse(ro_root).unwrap_err().contains("readonly"));

        let nonroot_user = r#"{
            "process": { "args": ["/bin/sh"], "user": { "uid": 1000, "gid": 1000 } },
            "root": { "path": "rootfs", "readonly": false }
        }"#;
        assert!(OciSpec::parse(nonroot_user)
            .unwrap_err()
            .contains("process.user"));

        let extra_gids = r#"{
            "process": { "args": ["/bin/sh"], "user": { "uid": 0, "gid": 0, "additionalGids": [42] } },
            "root": { "path": "rootfs", "readonly": false }
        }"#;
        assert!(OciSpec::parse(extra_gids)
            .unwrap_err()
            .contains("process.user"));

        let root_user_ok = r#"{
            "process": { "args": ["/bin/sh"], "user": { "uid": 0, "gid": 0 } },
            "root": { "path": "rootfs", "readonly": false }
        }"#;
        assert!(OciSpec::parse(root_user_ok).is_ok());

        for (label, json) in [
            (
                "capabilities",
                r#"{"process":{"args":["/bin/sh"],"capabilities":{"bounding":["CAP_NET_RAW"]}},"root":{"path":"rootfs"}}"#,
            ),
            (
                "noNewPrivileges",
                r#"{"process":{"args":["/bin/sh"],"noNewPrivileges":true},"root":{"path":"rootfs"}}"#,
            ),
            (
                "seccomp",
                r#"{"process":{"args":["/bin/sh"]},"root":{"path":"rootfs"},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_ERRNO"}}}"#,
            ),
            (
                "namespace path",
                r#"{"process":{"args":["/bin/sh"]},"root":{"path":"rootfs"},"linux":{"namespaces":[{"type":"uts","path":"/proc/1/ns/uts"}]}}"#,
            ),
            (
                "mounts",
                r#"{"process":{"args":["/bin/sh"]},"root":{"path":"rootfs"},"mounts":[{"destination":"/data","type":"tmpfs"}]}"#,
            ),
            (
                "maskedPaths",
                r#"{"process":{"args":["/bin/sh"]},"root":{"path":"rootfs"},"linux":{"maskedPaths":["/proc/kcore"]}}"#,
            ),
            (
                "readonlyPaths",
                r#"{"process":{"args":["/bin/sh"]},"root":{"path":"rootfs"},"linux":{"readonlyPaths":["/proc/sys"]}}"#,
            ),
            (
                "sysctl",
                r#"{"process":{"args":["/bin/sh"]},"root":{"path":"rootfs"},"linux":{"sysctl":{"net.ipv4.ip_forward":"1"}}}"#,
            ),
            (
                "shared rootfsPropagation",
                r#"{"process":{"args":["/bin/sh"]},"root":{"path":"rootfs"},"linux":{"rootfsPropagation":"shared","namespaces":[{"type":"mount"}]}}"#,
            ),
            (
                "slave rootfsPropagation",
                r#"{"process":{"args":["/bin/sh"]},"root":{"path":"rootfs"},"linux":{"rootfsPropagation":"slave","namespaces":[{"type":"mount"}]}}"#,
            ),
            (
                "rootfsPropagation without mount namespace",
                r#"{"process":{"args":["/bin/sh"]},"root":{"path":"rootfs"},"linux":{"rootfsPropagation":"private","namespaces":[{"type":"uts"}]}}"#,
            ),
            (
                "apparmorProfile",
                r#"{"process":{"args":["/bin/sh"],"apparmorProfile":"docker-default"},"root":{"path":"rootfs"}}"#,
            ),
            (
                "selinuxLabel",
                r#"{"process":{"args":["/bin/sh"],"selinuxLabel":"system_u:system_r:container_t:s0"},"root":{"path":"rootfs"}}"#,
            ),
            (
                "process.user.umask",
                r#"{"process":{"args":["/bin/sh"],"user":{"uid":0,"gid":0,"umask":63}},"root":{"path":"rootfs"}}"#,
            ),
            (
                "process.oomScoreAdj",
                r#"{"process":{"args":["/bin/sh"],"oomScoreAdj":-500},"root":{"path":"rootfs"}}"#,
            ),
            (
                "hooks",
                r#"{"process":{"args":["/bin/sh"]},"root":{"path":"rootfs"},"hooks":{"prestart":[{"path":"/bin/true"}]}}"#,
            ),
            (
                "string uid",
                r#"{"process":{"args":["/bin/sh"],"user":{"uid":"1000","gid":0}},"root":{"path":"rootfs"}}"#,
            ),
            (
                "string gid",
                r#"{"process":{"args":["/bin/sh"],"user":{"uid":0,"gid":"1000"}},"root":{"path":"rootfs"}}"#,
            ),
            (
                "fractional uid",
                r#"{"process":{"args":["/bin/sh"],"user":{"uid":0.5,"gid":0}},"root":{"path":"rootfs"}}"#,
            ),
            (
                "negative uid",
                r#"{"process":{"args":["/bin/sh"],"user":{"uid":-1,"gid":0}},"root":{"path":"rootfs"}}"#,
            ),
            (
                "string noNewPrivileges",
                r#"{"process":{"args":["/bin/sh"],"noNewPrivileges":"true"},"root":{"path":"rootfs"}}"#,
            ),
            (
                "string root.readonly",
                r#"{"process":{"args":["/bin/sh"]},"root":{"path":"rootfs","readonly":"true"}}"#,
            ),
            (
                "mistyped user object",
                r#"{"process":{"args":["/bin/sh"],"user":"nobody"},"root":{"path":"rootfs"}}"#,
            ),
            (
                "null uid in explicit user object",
                r#"{"process":{"args":["/bin/sh"],"user":{"uid":null,"gid":0}},"root":{"path":"rootfs"}}"#,
            ),
            (
                "missing uid in explicit user object",
                r#"{"process":{"args":["/bin/sh"],"user":{"gid":0}},"root":{"path":"rootfs"}}"#,
            ),
            (
                "missing gid in explicit user object",
                r#"{"process":{"args":["/bin/sh"],"user":{"uid":0}},"root":{"path":"rootfs"}}"#,
            ),
        ] {
            assert!(
                OciSpec::parse(json).is_err(),
                "expected rejection for unsupported {}",
                label
            );
        }

        let private_prop_ok = r#"{
            "process": { "args": ["/bin/sh"] },
            "root": { "path": "rootfs" },
            "linux": {
                "rootfsPropagation": "private",
                "namespaces": [ { "type": "mount" }, { "type": "uts" } ]
            }
        }"#;
        let parsed = OciSpec::parse(private_prop_ok).unwrap();
        assert_eq!(parsed.rootfs_propagation.as_deref(), Some("private"));
        assert_eq!(parsed.unshare_flags(), CLONE_NEWNS | CLONE_NEWUTS);
    }

    #[test]
    fn test_exclusive_id_reservation_and_active_delete_guard() {
        let base = env::temp_dir().join(format!("nilix-run-id-test-{}", sys::pid()));
        let _ = fs::remove_dir_all(&base);
        let boot_id = read_boot_id().expect("read boot_id");
        let pid_ns = read_pid_ns_id().expect("read pid_ns");
        let my_start = read_proc_stat_starttime(sys::pid()).expect("read self stat");
        assert!(my_start > 0);
        let active = ContainerState {
            oci_version: "1.0.2".into(),
            id: "ctr1".into(),
            status: "running".into(),
            boot_id: boot_id.clone(),
            pid_ns: pid_ns.clone(),
            pid: sys::pid(),
            pid_start_time: my_start,
            launcher_pid: sys::pid(),
            launcher_start_time: my_start,
            bundle: "/tmp".into(),
            hostname: "ctr1".into(),
            planned_cgroup_dirs: Vec::new(),
            created_cgroup_dirs: Vec::new(),
        };
        let dir = publish_initial_state_dir(&base, "ctr1", &active)
            .expect("first atomic publication succeeds");
        assert!(dir.join("state.json").is_file());
        assert!(
            publish_initial_state_dir(&base, "ctr1", &active).is_err(),
            "duplicate container ID must fail"
        );

        // Partial / malformed state.json must block delete.
        fs::write(dir.join("state.json"), "{partial").unwrap();
        assert!(check_deletable_state(&dir, "ctr1").is_err());

        // Active running state pointing at our own live PID must block delete.
        write_state(&dir, &active).unwrap();
        assert!(check_deletable_state(&dir, "ctr1").is_err());

        // Same-boot record from a different PID namespace MUST block delete even
        // if its PIDs would return ESRCH in our namespace.
        let other_pid_ns = ContainerState {
            pid_ns: "pid:[9999999999]".into(),
            pid: 2_000_000,
            launcher_pid: 2_000_001,
            ..active.clone()
        };
        write_state(&dir, &other_pid_ns).unwrap();
        assert!(
            check_deletable_state(&dir, "ctr1").is_err(),
            "different PID namespace must block same-boot delete"
        );

        // Stale running record from a previous boot allows recovery delete,
        // and MUST NOT authorize removal of any current-boot cgroup paths.
        let prior_boot = ContainerState {
            boot_id: "00000000-0000-0000-0000-000000000000".into(),
            created_cgroup_dirs: vec![TrackedCgroupDir {
                path: "/sys/fs/cgroup/should-not-remove".into(),
                dev: 1,
                ino: 2,
            }],
            ..active.clone()
        };
        write_state(&dir, &prior_boot).unwrap();
        let prior_cgroups = check_deletable_state(&dir, "ctr1").expect("prior boot deletable");
        assert!(
            prior_cgroups.confirmed.is_empty() && prior_cgroups.legacy_unverified.is_empty(),
            "prior-boot delete must not return cgroup paths to remove"
        );

        // Creating state with live launcher must block delete.
        let creating = ContainerState {
            status: "creating".into(),
            pid: 0,
            pid_start_time: 0,
            ..active.clone()
        };
        write_state(&dir, &creating).unwrap();
        assert!(check_deletable_state(&dir, "ctr1").is_err());

        // Stopped state allows delete.
        let stopped = ContainerState {
            status: "stopped".into(),
            pid: 0,
            pid_start_time: 0,
            launcher_pid: 0,
            launcher_start_time: 0,
            ..active
        };
        write_state(&dir, &stopped).unwrap();
        assert!(check_deletable_state(&dir, "ctr1").is_ok());

        // Delete succeeds using the bounded state-root lock and cleans up the directory.
        assert_eq!(cmd_delete(&base, "ctr1"), 0);
        assert!(!dir.exists());
        assert!(base.join(".state.lock").is_file());
        assert!(!base.join(".locks").exists());
        // Second delete fails cleanly without creating any new per-ID lock files.
        assert_eq!(cmd_delete(&base, "ctr1"), 1);
        assert_eq!(cmd_delete(&base, "never-existed"), 1);
        let entries: Vec<_> = fs::read_dir(&base).unwrap().collect();
        assert_eq!(entries.len(), 1, "only .state.lock should exist");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_pidfd_inspection_error_and_missing_proc_fail_closed() {
        // EMFILE (24) from pidfd_open must return Err (fail closed), NOT Ok(false).
        let emfile = Err(io::Error::from_raw_os_error(24));
        assert!(classify_pidfd_liveness(emfile, 1234, Some(99)).is_err());

        // ESRCH (3) from pidfd_open confirms the process exited -> Ok(false).
        let esrch = Err(io::Error::from_raw_os_error(ERRNO_ESRCH));
        assert!(!classify_pidfd_liveness(esrch, 1234, Some(99)).unwrap());

        // Missing `/proc/<pid>/stat` (ENOENT) while the open pidfd points to a
        // live process must fail closed (Err), never Ok(false).
        let my_pid = sys::pid();
        let live_pfd = sys::pidfd_open(my_pid, 0);
        assert!(
            classify_pidfd_liveness_with(live_pfd, my_pid, Some(99), |_| {
                Err(io::Error::from_raw_os_error(ERRNO_ENOENT))
            })
            .is_err()
        );
    }

    #[test]
    fn test_parse_signal_and_reject_unknown() {
        assert_eq!(parse_signal(None).unwrap(), SIGTERM);
        assert_eq!(parse_signal(Some("TERM")).unwrap(), SIGTERM);
        assert_eq!(parse_signal(Some("SIGTERM")).unwrap(), SIGTERM);
        assert_eq!(parse_signal(Some("HUP")).unwrap(), SIGHUP);
        assert_eq!(parse_signal(Some("sighup")).unwrap(), SIGHUP);
        assert_eq!(parse_signal(Some("USR1")).unwrap(), SIGUSR1);
        assert_eq!(parse_signal(Some("9")).unwrap(), SIGKILL);
        assert!(parse_signal(Some("BOGUS")).is_err());
        assert!(parse_signal(Some("0")).is_err());
        assert!(parse_signal(Some("-1")).is_err());
        assert!(parse_signal(Some("99")).is_err());
        assert!(parse_signal(Some("")).is_err());
    }

    #[test]
    fn test_signal_verified_process_rejects_stale_identity_and_prior_boot() {
        let my_pid = sys::pid();
        let boot_id = read_boot_id().expect("read boot_id");
        let pid_ns = read_pid_ns_id().expect("read pid_ns");
        let my_start = read_proc_stat_starttime(my_pid).expect("read self stat");
        assert!(my_start > 0);
        // Matching boot_id, pid_ns, and starttime accepts signal 0 via pidfd_send_signal.
        assert!(
            signal_verified_process(my_pid, &boot_id, &boot_id, &pid_ns, &pid_ns, my_start, 0)
                .is_ok()
        );
        // Mismatched boot_id (record from an earlier boot) MUST be rejected.
        assert!(signal_verified_process(
            my_pid,
            "00000000-0000-0000-0000-000000000000",
            &boot_id,
            &pid_ns,
            &pid_ns,
            my_start,
            SIGTERM
        )
        .is_err());
        // Mismatched PID namespace MUST be rejected.
        assert!(signal_verified_process(
            my_pid,
            &boot_id,
            &boot_id,
            "pid:[9999999999]",
            &pid_ns,
            my_start,
            SIGTERM
        )
        .is_err());
        // Mismatched starttime (simulating PID reuse) MUST be rejected before signaling.
        assert!(signal_verified_process(
            my_pid,
            &boot_id,
            &boot_id,
            &pid_ns,
            &pid_ns,
            my_start.wrapping_add(1),
            SIGTERM
        )
        .is_err());
        // Zero starttime MUST be rejected.
        assert!(
            signal_verified_process(my_pid, &boot_id, &boot_id, &pid_ns, &pid_ns, 0, SIGTERM)
                .is_err()
        );
    }

    #[test]
    fn test_exec_via_path_continues_past_eacces_to_usable_candidate() {
        let args = vec!["tool".to_string()];
        let env_list = vec!["PATH=/noexec/bin:/usable/bin".to_string()];
        let mut tried: Vec<PathBuf> = Vec::new();
        let (code, _) = exec_via_path_with(&args, &env_list, |cand| {
            tried.push(cand.to_path_buf());
            if cand == Path::new("/noexec/bin/tool") {
                Err(io::Error::from_raw_os_error(ERRNO_EACCES))
            } else {
                Ok(())
            }
        });
        assert_eq!(code, 0);
        assert_eq!(
            tried,
            vec![
                PathBuf::from("/noexec/bin/tool"),
                PathBuf::from("/usable/bin/tool")
            ]
        );

        // If every candidate fails with EACCES, exit code must be 126.
        let (denied_code, _) = exec_via_path_with(&args, &env_list, |_| {
            Err(io::Error::from_raw_os_error(ERRNO_EACCES))
        });
        assert_eq!(denied_code, 126);

        // If every candidate fails with ENOENT, exit code must be 127.
        let (missing_code, _) = exec_via_path_with(&args, &env_list, |_| {
            Err(io::Error::from_raw_os_error(ERRNO_ENOENT))
        });
        assert_eq!(missing_code, 127);
    }

    #[test]
    fn test_cgroup_preparation_before_fork() {
        let base = env::temp_dir().join(format!("nilix-run-prepare-{}", sys::pid()));
        fs::create_dir(&base).unwrap();
        let root = base.join("cgroup");
        let delegated = root.join("delegated");
        fs::create_dir_all(&delegated).unwrap();
        let state_root = base.join("state");
        let initial = ContainerState {
            oci_version: "1.0.2".into(),
            id: "test".into(),
            status: "creating".into(),
            boot_id: "test-boot".into(),
            pid_ns: "test-ns".into(),
            pid: 0,
            pid_start_time: 0,
            launcher_pid: sys::pid(),
            launcher_start_time: 1,
            bundle: base.display().to_string(),
            hostname: "test".into(),
            planned_cgroup_dirs: Vec::new(),
            created_cgroup_dirs: Vec::new(),
        };
        let state_dir = publish_initial_state_dir(&state_root, "test", &initial).unwrap();
        fs::write(state_root.join(".state.lock"), []).unwrap();

        // Supply the open error deterministically, even when tests run as root.
        // Planning, mkdir, journaling and the state lock all use the real paths.
        for errno in [ERRNO_EACCES, ERRNO_EPERM] {
            let mut state = initial.clone();
            let err = prepare_cgroup_under(
                &root,
                "/delegated/child",
                &state_root,
                &state_dir,
                &mut state,
                |path| {
                    assert_eq!(path, delegated.join("child/cgroup.procs"));
                    Err(io::Error::from_raw_os_error(errno))
                },
            )
            .err()
            .unwrap();
            assert!(
                err.contains("root or delegated cgroup v2 permissions"),
                "{err}"
            );
            assert!(err.contains("child/cgroup.procs"), "{err}");
            assert!(err.contains(&format!("os error {errno}")), "{err}");
            assert_eq!(state.created_cgroup_dirs.len(), 1);
            assert!(state.planned_cgroup_dirs.is_empty());
            assert_eq!(
                fs::read_to_string(state_dir.join("state.json"))
                    .unwrap()
                    .trim(),
                state.to_json()
            );
            remove_created_cgroups_with_retry_under(
                &state_root,
                &root,
                &state.boot_id,
                Some("test"),
                &state.created_cgroup_dirs,
                &[],
            )
            .unwrap();
            assert!(!delegated.join("child").exists());
            assert!(delegated.is_dir());
        }

        let mut state = initial;
        let err = prepare_cgroup_under(
            &root,
            "/delegated",
            &state_root,
            &state_dir,
            &mut state,
            open_cgroup_procs,
        )
        .err()
        .unwrap();
        assert!(err.contains("delegated/cgroup.procs"), "{err}");
        assert!(!err.contains("root or delegated"), "{err}");

        let procs = delegated.join("cgroup.procs");
        fs::write(&procs, "unchanged").unwrap();
        let prepared = prepare_cgroup_under(
            &root,
            "/delegated",
            &state_root,
            &state_dir,
            &mut state,
            open_cgroup_procs,
        )
        .unwrap();
        assert_eq!(prepared.expected, "/delegated");
        assert!(state.created_cgroup_dirs.is_empty());
        assert_eq!(fs::read_to_string(&procs).unwrap(), "unchanged");
        drop(prepared);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn test_cgroup_dir_tracking_preserves_preexisting_parents() {
        let base = env::temp_dir().join(format!("nilix-run-cg-test-{}", sys::pid()));
        let _ = fs::remove_dir_all(&base);
        let existing_parent = base.join("preexisting");
        fs::create_dir_all(&existing_parent).unwrap();

        let planned = plan_cgroup_dirs_under(&base, "preexisting/sub/ctr").unwrap();
        let (leaf, created) = create_cgroup_dirs_under(&base, "preexisting/sub/ctr").unwrap();
        let created_paths: Vec<String> = created.iter().map(|d| d.path.clone()).collect();
        assert_eq!(planned, created_paths);
        assert_eq!(leaf, base.join("preexisting/sub/ctr"));
        assert_eq!(
            created_paths,
            vec![
                base.join("preexisting/sub/ctr").display().to_string(),
                base.join("preexisting/sub").display().to_string(),
            ]
        );
        // Remove tracked dirs in deepest-first order and confirm preexisting parent stays.
        for d in &created {
            let _ = fs::remove_dir(&d.path);
        }
        assert!(!base.join("preexisting/sub").exists());
        assert!(existing_parent.is_dir());

        // Overlapping containers + unrelated `lost+found` directory in `state_root`:
        // `lost+found` must never block empty-candidate teardown or cgroup cleanup.
        let state_root = base.join("state");
        fs::create_dir_all(state_root.join("lost+found")).unwrap();
        remove_created_cgroups_with_retry_under(&state_root, &base, "boot-A", None, &[], &[])
            .expect("empty candidates must succeed even with lost+found in state_root");

        let (_, created_one) = create_cgroup_dirs_under(&base, "jobs/one").unwrap();
        let (_, created_two) = create_cgroup_dirs_under(&base, "jobs/two").unwrap();
        remove_created_cgroups_with_retry_under(
            &state_root,
            &base,
            "boot-A",
            None,
            &created_one,
            &[],
        )
        .unwrap();
        assert!(!base.join("jobs/one").exists());
        assert!(
            base.join("jobs").is_dir(),
            "busy parent must remain while jobs/two exists"
        );
        assert!(state_root.join(".pending_cgroups").is_file());

        // Prior-boot pending entries must NOT remove current-boot directories.
        remove_created_cgroups_with_retry_under(&state_root, &base, "boot-B", None, &[], &[])
            .unwrap();
        assert!(base.join("jobs").is_dir());

        // Re-record under boot-A, then finish jobs/two -> both jobs/two and jobs removed.
        remove_created_cgroups_with_retry_under(
            &state_root,
            &base,
            "boot-A",
            None,
            &created_one,
            &[],
        )
        .unwrap();
        remove_created_cgroups_with_retry_under(
            &state_root,
            &base,
            "boot-A",
            None,
            &created_two,
            &[],
        )
        .unwrap();
        assert!(!base.join("jobs/two").exists());
        assert!(!base.join("jobs").exists());
        assert!(!state_root.join(".pending_cgroups").exists());

        // Interrupted launcher A in state_root A planned `shared/g` before mkdir
        // and died; launcher B in a DIFFERENT `--root` (state_root_b) created
        // `shared/g` and retained it (`--keep`).
        // Deleting A must NOT remove B's `shared/g` because A only had unconfirmed
        // `plannedCgroupDirs` (and even a stale `(dev, ino)` would mismatch B's dir).
        let state_root_b = base.join("state_b");
        fs::create_dir_all(&state_root_b).unwrap();
        let pid_ns = read_pid_ns_id().expect("pid_ns");
        let planned_shared = plan_cgroup_dirs_under(&base, "shared/g").unwrap();
        let ctr_a_state = ContainerState {
            oci_version: "1.0.2".into(),
            id: "ctr-a".into(),
            status: "creating".into(),
            boot_id: "boot-A".into(),
            pid_ns: pid_ns.clone(),
            pid: 0,
            pid_start_time: 0,
            launcher_pid: 2_000_999,
            launcher_start_time: 12345,
            bundle: "/tmp".into(),
            hostname: "ctr-a".into(),
            planned_cgroup_dirs: planned_shared.clone(),
            created_cgroup_dirs: Vec::new(),
        };
        let ctr_a_dir = publish_initial_state_dir(&state_root, "ctr-a", &ctr_a_state).unwrap();
        let (_, created_b) = create_cgroup_dirs_under(&base, "shared/g").unwrap();
        let ctr_b_state = ContainerState {
            oci_version: "1.0.2".into(),
            id: "ctr-b".into(),
            status: "stopped".into(),
            boot_id: "boot-A".into(),
            pid_ns: pid_ns.clone(),
            pid: 0,
            pid_start_time: 0,
            launcher_pid: 0,
            launcher_start_time: 0,
            bundle: "/tmp".into(),
            hostname: "ctr-b".into(),
            planned_cgroup_dirs: Vec::new(),
            created_cgroup_dirs: created_b.clone(),
        };
        let ctr_b_dir = publish_initial_state_dir(&state_root_b, "ctr-b", &ctr_b_state).unwrap();
        // Because `shared/g` now exists on disk while A only has unconfirmed
        // `plannedCgroupDirs`, A's same-boot recovery refuses to delete either
        // B's host directory or A's recovery record until ownership is resolved.
        let real_boot = read_boot_id().expect("boot_id");
        let mut ctr_a_real_boot = ctr_a_state.clone();
        ctr_a_real_boot.boot_id = real_boot.clone();
        write_state(&ctr_a_dir, &ctr_a_real_boot).unwrap();
        assert!(
            check_deletable_state(&ctr_a_dir, "ctr-a").is_err(),
            "unresolved existing planned cgroup dirs must retain state and surface error"
        );
        // Even a stale confirmed record with a mismatched inode MUST NOT delete B's dir.
        let stale_wrong_ino = vec![TrackedCgroupDir {
            path: created_b[0].path.clone(),
            dev: created_b[0].dev,
            ino: created_b[0].ino.wrapping_add(1),
        }];
        remove_created_cgroups_with_retry_under(
            &state_root,
            &base,
            "boot-A",
            Some("ctr-a"),
            &stale_wrong_ino,
            &[],
        )
        .unwrap();
        assert!(
            base.join("shared/g").is_dir(),
            "stale/mismatched inode record must preserve ctr-b's cgroup across state roots"
        );
        // Deleting ctr-b removes `shared/g` and `shared` once B cleans up its confirmed inodes.
        remove_created_cgroups_with_retry_under(
            &state_root_b,
            &base,
            "boot-A",
            Some("ctr-b"),
            &created_b,
            &[],
        )
        .unwrap();
        let _ = fs::remove_dir_all(&ctr_b_dir);
        assert!(!base.join("shared/g").exists());
        assert!(!base.join("shared").exists());
        // Once `shared/g` no longer exists, ctr-a's unconfirmed plan is resolved and deletable.
        let a_final = check_deletable_state(&ctr_a_dir, "ctr-a").unwrap();
        assert!(a_final.confirmed.is_empty() && a_final.legacy_unverified.is_empty());
        let _ = fs::remove_dir_all(&ctr_a_dir);

        // Legacy string-only `createdCgroupDirs` inside a retained `--keep` state.json
        // must be surfaced and persisted into `.pending_cgroups` before removing state.
        let legacy_keep_dir = base.join("legacy_keep_cg");
        fs::create_dir_all(&legacy_keep_dir).unwrap();
        let legacy_ctr_dir = state_root.join("legacy-ctr");
        fs::create_dir_all(&legacy_ctr_dir).unwrap();
        fs::write(
            legacy_ctr_dir.join("state.json"),
            format!(
                "{{\"ociVersion\":\"1.0.2\",\"id\":\"legacy-ctr\",\"status\":\"stopped\",\"bootId\":\"{}\",\"pidNs\":\"{}\",\"pid\":0,\"pidStartTime\":\"0\",\"launcherPid\":0,\"launcherStartTime\":\"0\",\"bundle\":\"/tmp\",\"hostname\":\"legacy-ctr\",\"createdCgroupDirs\":[\"{}\"]}}\n",
                real_boot,
                pid_ns,
                legacy_keep_dir.display()
            ),
        )
        .unwrap();
        let legacy_del = check_deletable_state(&legacy_ctr_dir, "legacy-ctr").unwrap();
        assert_eq!(
            legacy_del.legacy_unverified,
            vec![legacy_keep_dir.display().to_string()]
        );
        remove_created_cgroups_with_retry_under(
            &state_root,
            &base,
            &real_boot,
            Some("legacy-ctr"),
            &legacy_del.confirmed,
            &legacy_del.legacy_unverified,
        )
        .unwrap();
        assert!(
            legacy_keep_dir.is_dir(),
            "legacy cgroup must not be blindly deleted"
        );
        assert!(
            state_root.join(".pending_cgroups").is_file(),
            "legacy state.json cgroup paths must be retained in .pending_cgroups"
        );
        let _ = fs::remove_dir_all(&legacy_ctr_dir);
        let _ = fs::remove_dir(&legacy_keep_dir);
        remove_created_cgroups_with_retry_under(&state_root, &base, &real_boot, None, &[], &[])
            .unwrap();
        assert!(!state_root.join(".pending_cgroups").exists());

        // Legacy string-only `.pending_cgroups` journal from a preceding release
        // within the same boot must be preserved without breaking ordinary runs.
        let legacy_dir = base.join("legacy_busy");
        fs::create_dir_all(&legacy_dir).unwrap();
        let legacy_journal = state_root.join(".pending_cgroups");
        fs::write(
            &legacy_journal,
            format!(
                "{{\"bootId\":\"boot-A\",\"dirs\":[\"{}\"]}}\n",
                legacy_dir.display()
            ),
        )
        .unwrap();
        remove_created_cgroups_with_retry_under(&state_root, &base, "boot-A", None, &[], &[])
            .expect("legacy string journal must not break ordinary runs");
        assert!(
            legacy_dir.is_dir(),
            "unverified legacy dir must not be deleted"
        );
        assert!(legacy_journal.is_file(), "legacy journal must be preserved");
        let _ = fs::remove_dir(&legacy_dir);
        remove_created_cgroups_with_retry_under(&state_root, &base, "boot-A", None, &[], &[])
            .unwrap();
        assert!(
            !legacy_journal.exists(),
            "journal removed once legacy path no longer exists"
        );

        // Failing to persist busy cgroups (e.g. missing boot_id) MUST return Err.
        let (_, created_three) = create_cgroup_dirs_under(&base, "busy/leaf").unwrap();
        let (_, _created_four) = create_cgroup_dirs_under(&base, "busy/other").unwrap();
        assert!(
            remove_created_cgroups_with_retry_under(
                &state_root,
                &base,
                "",
                None,
                &created_three,
                &[],
            )
            .is_err(),
            "busy cgroup without valid boot_id must propagate Err"
        );

        // Unreadable or malformed `.pending_cgroups` journal MUST propagate Err
        // and leave the journal file intact (never unlink it).
        let journal = state_root.join(".pending_cgroups");
        fs::write(&journal, "{not-valid-json").unwrap();
        assert!(
            remove_created_cgroups_with_retry_under(&state_root, &base, "boot-A", None, &[], &[])
                .is_err(),
            "malformed pending journal must fail without unlinking"
        );
        assert!(
            journal.is_file(),
            "malformed pending journal must be preserved"
        );
        let _ = fs::remove_file(&journal);
        // Simulate read failure by replacing journal path with a directory.
        fs::create_dir(&journal).unwrap();
        assert!(
            remove_created_cgroups_with_retry_under(&state_root, &base, "boot-A", None, &[], &[])
                .is_err(),
            "unreadable pending journal must fail without unlinking"
        );
        assert!(
            journal.is_dir(),
            "unreadable pending journal entry must remain untouched"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_transient_ebusy_retries_and_skips_sleep_for_external_children() {
        let base = env::temp_dir().join(format!("nilix-run-ebusy-retry-test-{}", sys::pid()));
        let _ = fs::remove_dir_all(&base);
        let state_root = base.join("state");
        fs::create_dir_all(&state_root).unwrap();

        // 1. Leaf cgroup returns EBUSY twice (simulating transient kernel charge
        //    drain right after waitpid) then succeeds on the 3rd attempt.
        let (_, created_leaf) = create_cgroup_dirs_under(&base, "nrp1").unwrap();
        let mut leaf_attempts = 0usize;
        let mut sleeps: Vec<u64> = Vec::new();
        remove_created_cgroups_with_retry_under_with(
            &state_root,
            &base,
            "boot-A",
            Some("nid1"),
            &created_leaf,
            &[],
            &[5, 10, 20],
            |p| {
                leaf_attempts += 1;
                if leaf_attempts <= 2 {
                    Err(io::Error::from_raw_os_error(ERRNO_EBUSY))
                } else {
                    fs::remove_dir(p)
                }
            },
            |ms| sleeps.push(ms),
        )
        .unwrap();
        assert!(!base.join("nrp1").exists());
        assert!(!state_root.join(".pending_cgroups").exists());
        assert_eq!(leaf_attempts, 3);
        assert_eq!(sleeps, vec![5, 10]);

        // 2. Nested cgroup `nested/leaf`: `leaf` returns EBUSY once while
        //    `nested` uses real `fs::remove_dir` (which would return ENOTEMPTY
        //    if attempted before `leaf` disappears); `nested` is deferred while
        //    its child is pending retry, and on attempt 1 both are removed cleanly.
        let (_, created_nested) = create_cgroup_dirs_under(&base, "nested/leaf").unwrap();
        let leaf_path = base.join("nested/leaf");
        let mut leaf_ebusy_once = true;
        let mut nested_sleeps: Vec<u64> = Vec::new();
        remove_created_cgroups_with_retry_under_with(
            &state_root,
            &base,
            "boot-A",
            Some("nid2"),
            &created_nested,
            &[],
            &[5, 10],
            |p| {
                if p == leaf_path && leaf_ebusy_once {
                    leaf_ebusy_once = false;
                    return Err(io::Error::from_raw_os_error(ERRNO_EBUSY));
                }
                fs::remove_dir(p)
            },
            |ms| nested_sleeps.push(ms),
        )
        .unwrap();
        assert!(!base.join("nested/leaf").exists());
        assert!(!base.join("nested").exists());
        assert!(!state_root.join(".pending_cgroups").exists());
        assert_eq!(nested_sleeps, vec![5]);

        // 3. Shared parent `jobs` with an active external sibling `jobs/two`:
        //    even when `rmdir("jobs")` reports EBUSY (as cgroupfs does), retry
        //    logic must skip sleeping because `jobs` is not a leaf.
        let (_, created_one) = create_cgroup_dirs_under(&base, "jobs/one").unwrap();
        let (_, _created_two) = create_cgroup_dirs_under(&base, "jobs/two").unwrap();
        let mut parent_sleeps: Vec<u64> = Vec::new();
        remove_created_cgroups_with_retry_under_with(
            &state_root,
            &base,
            "boot-A",
            Some("one"),
            &created_one,
            &[],
            &[5, 10, 20],
            |p| {
                if p == base.join("jobs") {
                    Err(io::Error::from_raw_os_error(ERRNO_EBUSY))
                } else {
                    fs::remove_dir(p)
                }
            },
            |ms| parent_sleeps.push(ms),
        )
        .unwrap();
        assert!(!base.join("jobs/one").exists());
        assert!(base.join("jobs").is_dir());
        assert!(state_root.join(".pending_cgroups").is_file());
        assert!(
            parent_sleeps.is_empty(),
            "must not sleep when only remaining EBUSY dir has a child subdir"
        );

        // 4. Multi-level `[multi/sub, multi]` where external `multi/sub/worker`
        //    exists: neither `multi/sub` nor `multi` is a leaf, so retry logic
        //    must break immediately with 0 sleeps (no wasted 255 ms stall).
        let (_, created_multi) = create_cgroup_dirs_under(&base, "multi/sub").unwrap();
        let (_, _created_worker) = create_cgroup_dirs_under(&base, "multi/sub/worker").unwrap();
        let mut multi_sleeps: Vec<u64> = Vec::new();
        remove_created_cgroups_with_retry_under_with(
            &state_root,
            &base,
            "boot-A",
            Some("multi-owner"),
            &created_multi,
            &[],
            &[5, 10, 20],
            |_| Err(io::Error::from_raw_os_error(ERRNO_EBUSY)),
            |ms| multi_sleeps.push(ms),
        )
        .unwrap();
        assert!(base.join("multi/sub/worker").is_dir());
        assert!(
            multi_sleeps.is_empty(),
            "must not sleep when multi-level EBUSY batch has no leaf dir"
        );

        // 5. Empty `current_boot_id` must fail closed BEFORE deleting `newly_done`.
        let empty_boot_state = base.join("empty_boot_state");
        fs::create_dir_all(&empty_boot_state).unwrap();
        let (_, created_guard) = create_cgroup_dirs_under(&base, "guard_leaf").unwrap();
        assert!(
            remove_created_cgroups_with_retry_under(
                &empty_boot_state,
                &base,
                "",
                None,
                &created_guard,
                &[],
            )
            .is_err(),
            "empty boot_id must fail closed"
        );
        assert!(
            base.join("guard_leaf").is_dir(),
            "empty boot_id must not delete newly_done directories"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_reconcile_pending_cgroups_best_effort_for_list_and_other_commands() {
        let base = env::temp_dir().join(format!("nilix-run-reconcile-test-{}", sys::pid()));
        let _ = fs::remove_dir_all(&base);
        let cg_root = base.join("cgroup");
        fs::create_dir_all(&cg_root).unwrap();

        // 1. Non-existent state_root must NOT be created by best-effort reconciliation.
        let missing_root = base.join("does-not-exist");
        reconcile_pending_cgroups_under_best_effort(&missing_root, &cg_root);
        assert!(
            !missing_root.exists(),
            "reconcile fast-path must not create missing state_root"
        );

        let state_root = base.join("state");
        fs::create_dir_all(&state_root).unwrap();
        let boot_id = read_boot_id().expect("read boot_id");
        let pid_ns = read_pid_ns_id().expect("read pid_ns");

        // 2. Persistent EBUSY persists `.pending_cgroups`; later best-effort
        //    reconciliation (as run by `list`/`state`/`kill`) removes both the
        //    empty cgroup directory and `.pending_cgroups`.
        let (_, created_nrp1) = create_cgroup_dirs_under(&cg_root, "nrp1").unwrap();
        remove_created_cgroups_with_retry_under_with(
            &state_root,
            &cg_root,
            &boot_id,
            Some("nid1"),
            &created_nrp1,
            &[],
            &[],
            |_| Err(io::Error::from_raw_os_error(ERRNO_EBUSY)),
            |_| {},
        )
        .unwrap();
        assert!(cg_root.join("nrp1").is_dir());
        assert!(state_root.join(".pending_cgroups").is_file());

        reconcile_pending_cgroups_under_best_effort(&state_root, &cg_root);
        assert!(!cg_root.join("nrp1").exists());
        assert!(!state_root.join(".pending_cgroups").exists());

        // 3. Best-effort reconciliation preserves cgroups still claimed by a
        //    `--keep` container's state.json while reclaiming unrelated stranded dirs.
        let (_, created_kept) = create_cgroup_dirs_under(&cg_root, "kept").unwrap();
        let (_, created_orphan) = create_cgroup_dirs_under(&cg_root, "orphan").unwrap();
        let kept_state = ContainerState {
            oci_version: "1.0.2".into(),
            id: "ctr-keep".into(),
            status: "stopped".into(),
            boot_id: boot_id.clone(),
            pid_ns,
            pid: 0,
            pid_start_time: 0,
            launcher_pid: 0,
            launcher_start_time: 0,
            bundle: "/tmp".into(),
            hostname: "ctr-keep".into(),
            planned_cgroup_dirs: Vec::new(),
            created_cgroup_dirs: created_kept.clone(),
        };
        let _kept_dir = publish_initial_state_dir(&state_root, "ctr-keep", &kept_state).unwrap();
        let mut both = created_kept.clone();
        both.extend(created_orphan);
        remove_created_cgroups_with_retry_under_with(
            &state_root,
            &cg_root,
            &boot_id,
            Some("ctr-keep"),
            &both,
            &[],
            &[],
            |_| Err(io::Error::from_raw_os_error(ERRNO_EBUSY)),
            |_| {},
        )
        .unwrap();
        assert!(state_root.join(".pending_cgroups").is_file());

        reconcile_pending_cgroups_under_best_effort(&state_root, &cg_root);
        assert!(
            cg_root.join("kept").is_dir(),
            "claimed --keep cgroup must be preserved"
        );
        assert!(
            !cg_root.join("orphan").exists(),
            "unclaimed stranded cgroup must be reclaimed"
        );
        assert!(!state_root.join(".pending_cgroups").exists());

        // 4. Stale `(dev, ino)` mismatch in `.pending_cgroups` preserves the
        //    recreated directory and cleans up the stale journal.
        let (_, created_recreated) = create_cgroup_dirs_under(&cg_root, "recreated").unwrap();
        let stale_entry = TrackedCgroupDir {
            path: created_recreated[0].path.clone(),
            dev: created_recreated[0].dev,
            ino: created_recreated[0].ino.wrapping_add(1),
        };
        let mut map = BTreeMap::new();
        map.insert("bootId".into(), JsonValue::String(boot_id.clone()));
        map.insert(
            "dirs".into(),
            JsonValue::Array(vec![stale_entry.to_json_value()]),
        );
        fs::write(
            state_root.join(".pending_cgroups"),
            format!("{}\n", JsonValue::Object(map).to_json_string()),
        )
        .unwrap();
        reconcile_pending_cgroups_under_best_effort(&state_root, &cg_root);
        assert!(
            cg_root.join("recreated").is_dir(),
            "mismatched inode directory must not be deleted"
        );
        assert!(
            !state_root.join(".pending_cgroups").exists(),
            "stale journal entry must be pruned"
        );

        // 5. Repeated best-effort reconciliation while an entry stays busy must
        //    not rewrite/rename `.pending_cgroups` when its contents are unchanged.
        let (_, created_busy) = create_cgroup_dirs_under(&cg_root, "still_busy_parent").unwrap();
        fs::create_dir(cg_root.join("still_busy_parent/child")).unwrap();
        remove_created_cgroups_with_retry_under_with(
            &state_root,
            &cg_root,
            &boot_id,
            None,
            &created_busy,
            &[],
            &[],
            |p| fs::remove_dir(p),
            |_| {},
        )
        .unwrap();
        let pending_file = state_root.join(".pending_cgroups");
        let ino_before = fs::symlink_metadata(&pending_file).unwrap().ino();
        reconcile_pending_cgroups_under_best_effort(&state_root, &cg_root);
        let ino_after = fs::symlink_metadata(&pending_file).unwrap().ino();
        assert_eq!(
            ino_before, ino_after,
            "unchanged .pending_cgroups must not be rewritten via temp+rename"
        );
        let _ = fs::remove_dir(cg_root.join("still_busy_parent/child"));
        reconcile_pending_cgroups_under_best_effort(&state_root, &cg_root);
        assert!(!cg_root.join("still_busy_parent").exists());
        assert!(!pending_file.exists());

        // 6. Corrupt `.pending_cgroups` must be preserved untouched by
        //    best-effort reconciliation (never unlinked).
        fs::write(&pending_file, "{corrupt").unwrap();
        reconcile_pending_cgroups_under_best_effort(&state_root, &cg_root);
        assert_eq!(
            fs::read_to_string(&pending_file).unwrap(),
            "{corrupt",
            "best-effort reconciliation must not unlink corrupt .pending_cgroups"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_validate_container_id() {
        assert!(validate_container_id("ctr-01_test.a").is_ok());
        assert!(validate_container_id("").is_err());
        assert!(validate_container_id("../escape").is_err());
        assert!(validate_container_id("a/b").is_err());
    }
}
