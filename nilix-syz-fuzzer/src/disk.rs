use anyhow::{bail, Context, Result};
#[cfg(unix)]
use nix::sys::signal::{kill, Signal};
#[cfg(unix)]
use nix::unistd::Pid;
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use crate::program::MAX_SYSCALLS;
use crate::protocol::{KCOV_BITMAP_SIZE, MAX_PROGRAM_SIZE, RESULT_HEADER_SIZE, RESULT_TAG_SIZE};

const PROGRAM_GUEST_PATH: &str = "/test/syz-program.bin";
const RESULT_GUEST_PATH: &str = "/test/syz-result.bin";
/// Empty probe file the kernel's optional R180-6 JBD2 write self-test opens at
/// `/mnt/test/alloc.bin` (see kernel/src/integration_test.rs).
const ALLOC_PROBE_GUEST_PATH: &str = "/test/alloc.bin";
const MIN_DISK_MIB: u64 = 16;
const MAX_DISK_MIB: u64 = 1024;
const MAX_RESULT_SIZE: usize =
    RESULT_HEADER_SIZE + MAX_SYSCALLS * 8 + KCOV_BITMAP_SIZE + RESULT_TAG_SIZE;
const DEFAULT_DISK_TOOL_TIMEOUT: Duration = Duration::from_secs(60);
const TOOL_POLL_INTERVAL: Duration = Duration::from_millis(10);
const MAX_STDERR_TAIL: usize = 4096;

/// Typed deadline error returned when a host Ext3 subprocess exceeds the shared
/// per-execution or campaign monotonic deadline.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("execution deadline exceeded while running {} to {action}", tool.display())]
pub struct ExecutionDeadlineExceeded {
    pub tool: PathBuf,
    pub action: String,
}

#[derive(Clone, Debug)]
pub struct Ext3Tools {
    pub mke2fs: PathBuf,
    pub debugfs: PathBuf,
    pub e2fsck: PathBuf,
}

impl Default for Ext3Tools {
    fn default() -> Self {
        Self {
            mke2fs: PathBuf::from("mke2fs"),
            debugfs: PathBuf::from("debugfs"),
            e2fsck: PathBuf::from("e2fsck"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Ext3Transport {
    tools: Ext3Tools,
    disk_mib: u64,
}

struct ToolOutput {
    status: ExitStatus,
    stderr_tail: String,
}

impl Ext3Transport {
    pub fn new(tools: Ext3Tools, disk_mib: u64) -> Result<Self> {
        if !(MIN_DISK_MIB..=MAX_DISK_MIB).contains(&disk_mib) {
            bail!("disk size must be {MIN_DISK_MIB}..={MAX_DISK_MIB} MiB");
        }
        Ok(Self { tools, disk_mib })
    }

    pub fn prepare(&self, work_dir: &Path, program: &[u8]) -> Result<PathBuf> {
        self.prepare_until(
            work_dir,
            program,
            Instant::now() + DEFAULT_DISK_TOOL_TIMEOUT,
        )
    }

    pub fn prepare_until(
        &self,
        work_dir: &Path,
        program: &[u8],
        deadline: Instant,
    ) -> Result<PathBuf> {
        if program.is_empty() || program.len() > MAX_PROGRAM_SIZE {
            bail!("program file size is outside the strict transport bound");
        }
        ensure_debugfs_safe_path(work_dir)?;

        let disk_path = work_dir.join("syz-disk.img");
        let program_path = work_dir.join("syz-program.host.bin");
        let verify_path = work_dir.join("syz-program.verify.bin");
        let alloc_path = work_dir.join("syz-alloc-probe.host.bin");
        ensure_debugfs_safe_path(&disk_path)?;
        ensure_debugfs_safe_path(&program_path)?;
        ensure_debugfs_safe_path(&verify_path)?;
        ensure_debugfs_safe_path(&alloc_path)?;

        let disk = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&disk_path)
            .with_context(|| format!("failed to create {}", disk_path.display()))?;
        disk.set_len(self.disk_mib * 1024 * 1024)
            .context("failed to size fresh Ext3 image")?;
        disk.sync_all().context("failed to sync fresh image file")?;

        write_new_file(&program_path, program)?;
        write_new_file(&alloc_path, &[])?;

        run_checked_until(
            &self.tools.mke2fs,
            &mke2fs_args(&disk_path),
            "create fresh Ext3 image",
            deadline,
        )?;
        run_checked_until(
            &self.tools.debugfs,
            &debugfs_args(&disk_path, true, "mkdir /test"),
            "create /test in Ext3 image",
            deadline,
        )?;
        let inject = format!("write {} {PROGRAM_GUEST_PATH}", utf8_path(&program_path)?);
        run_checked_until(
            &self.tools.debugfs,
            &debugfs_args(&disk_path, true, &inject),
            "inject syz program into Ext3 image",
            deadline,
        )?;
        let inject_alloc = format!("write {} {ALLOC_PROBE_GUEST_PATH}", utf8_path(&alloc_path)?);
        run_checked_until(
            &self.tools.debugfs,
            &debugfs_args(&disk_path, true, &inject_alloc),
            "inject R180-6 alloc probe into Ext3 image",
            deadline,
        )?;
        self.repair_image_until(&disk_path, deadline)?;

        let dump = format!("dump -p {PROGRAM_GUEST_PATH} {}", utf8_path(&verify_path)?);
        run_checked_until(
            &self.tools.debugfs,
            &debugfs_args(&disk_path, false, &dump),
            "verify injected syz program",
            deadline,
        )?;
        let verified =
            std::fs::read(&verify_path).context("failed to read program verification dump")?;
        if verified != program {
            bail!("Ext3 program verification mismatch");
        }

        Ok(disk_path)
    }

    pub fn extract_result(&self, disk_path: &Path, work_dir: &Path) -> Result<Vec<u8>> {
        self.extract_result_until(
            disk_path,
            work_dir,
            Instant::now() + DEFAULT_DISK_TOOL_TIMEOUT,
        )
    }

    pub fn extract_result_until(
        &self,
        disk_path: &Path,
        work_dir: &Path,
        deadline: Instant,
    ) -> Result<Vec<u8>> {
        ensure_debugfs_safe_path(disk_path)?;
        ensure_debugfs_safe_path(work_dir)?;
        let disk_before = image_sha256(disk_path)?;

        let output_path = work_dir.join("syz-result.host.bin");
        ensure_debugfs_safe_path(&output_path)?;
        if output_path.exists() {
            bail!("result extraction output already exists");
        }
        let dump = format!("dump -p {RESULT_GUEST_PATH} {}", utf8_path(&output_path)?);
        let extraction = run_checked_until(
            &self.tools.debugfs,
            &debugfs_args(disk_path, false, &dump),
            "extract authenticated syz result",
            deadline,
        );
        let disk_after = image_sha256(disk_path)?;
        write_new_file(
            &work_dir.join("extraction-disk.sha256"),
            format!(
                "before={}\nafter={}\n",
                hex::encode(disk_before),
                hex::encode(disk_after)
            )
            .as_bytes(),
        )?;
        if disk_before != disk_after {
            bail!("guest disk changed during read-only result extraction");
        }
        extraction?;

        let metadata = std::fs::metadata(&output_path)
            .context("debugfs did not create a result extraction file")?;
        if metadata.len() == 0 || metadata.len() > MAX_RESULT_SIZE as u64 {
            bail!(
                "result file length {} is outside 1..={MAX_RESULT_SIZE}",
                metadata.len()
            );
        }
        std::fs::read(&output_path).context("failed to read extracted syz result")
    }

    fn repair_image_until(&self, disk_path: &Path, deadline: Instant) -> Result<()> {
        let output = run_until(
            &self.tools.e2fsck,
            &e2fsck_args(disk_path),
            "check Ext3 image",
            deadline,
        )?;
        match output.status.code() {
            Some(0 | 1) => Ok(()),
            code => bail!("e2fsck failed with status {code:?}: {}", output.stderr_tail),
        }
    }
}

fn image_sha256(path: &Path) -> Result<[u8; 32]> {
    let mut file = std::fs::File::open(path).context("failed to open guest disk for hashing")?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .context("failed to hash guest disk")?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    Ok(hash.finalize().into())
}

pub fn ensure_qemu_safe_path(path: &Path) -> Result<()> {
    let value = utf8_path(path)?;
    if value.contains(',') || value.chars().any(char::is_control) {
        bail!("QEMU drive path contains a comma or control character: {value:?}");
    }
    Ok(())
}

fn ensure_debugfs_safe_path(path: &Path) -> Result<()> {
    let value = utf8_path(path)?;
    if value.is_empty()
        || value.bytes().any(|byte| {
            !(byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-'))
        })
    {
        bail!("path is unsafe for debugfs command syntax: {value:?}");
    }
    Ok(())
}

fn utf8_path(path: &Path) -> Result<&str> {
    path.to_str()
        .with_context(|| format!("path is not valid UTF-8: {}", path.display()))
}

fn write_new_file(path: &Path, data: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    file.write_all(data)
        .with_context(|| format!("failed to write {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("failed to sync {}", path.display()))
}

fn mke2fs_args(image: &Path) -> Vec<OsString> {
    ["-q", "-F", "-t", "ext3", "-b", "4096"]
        .into_iter()
        .map(OsString::from)
        .chain(std::iter::once(image.as_os_str().to_owned()))
        .collect()
}

fn debugfs_args(image: &Path, writable: bool, request: &str) -> Vec<OsString> {
    let mut args = Vec::with_capacity(4);
    if writable {
        args.push(OsString::from("-w"));
    }
    args.push(OsString::from("-R"));
    args.push(OsString::from(request));
    args.push(image.as_os_str().to_owned());
    args
}

fn e2fsck_args(image: &Path) -> Vec<OsString> {
    vec![OsString::from("-pf"), image.as_os_str().to_owned()]
}

fn run_checked_until(
    command: &Path,
    args: &[OsString],
    action: &str,
    deadline: Instant,
) -> Result<ToolOutput> {
    let output = run_until(command, args, action, deadline)?;
    if !output.status.success() {
        bail!(
            "failed to {action}; {} exited with {:?}: {}",
            command.display(),
            output.status.code(),
            output.stderr_tail
        );
    }
    Ok(output)
}

fn run_until(
    command: &Path,
    args: &[OsString],
    action: &str,
    deadline: Instant,
) -> Result<ToolOutput> {
    if Instant::now() >= deadline {
        return Err(ExecutionDeadlineExceeded {
            tool: command.to_path_buf(),
            action: action.to_string(),
        }
        .into());
    }

    let mut stderr_file =
        tempfile::tempfile().context("failed to create temporary stderr capture file")?;
    let stderr_writer = stderr_file
        .try_clone()
        .context("failed to clone stderr capture handle")?;

    let mut cmd = Command::new(command);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_writer));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to execute {} to {action}", command.display()))?;

    loop {
        if let Some(status) = child.try_wait().with_context(|| {
            format!("failed while waiting for {} to {action}", command.display())
        })? {
            let stderr_tail = read_stderr_tail(&mut stderr_file);
            return Ok(ToolOutput {
                status,
                stderr_tail,
            });
        }

        let now = Instant::now();
        if now >= deadline {
            kill_and_reap_tool(&mut child);
            return Err(ExecutionDeadlineExceeded {
                tool: command.to_path_buf(),
                action: action.to_string(),
            }
            .into());
        }

        std::thread::sleep(TOOL_POLL_INTERVAL.min(deadline - now));
    }
}

fn kill_and_reap_tool(child: &mut Child) {
    #[cfg(unix)]
    {
        if let Ok(raw_pid) = i32::try_from(child.id()) {
            let _ = kill(Pid::from_raw(-raw_pid), Signal::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn read_stderr_tail(file: &mut std::fs::File) -> String {
    let Ok(length) = file.metadata().map(|m| m.len()) else {
        return String::new();
    };
    let start = length.saturating_sub(MAX_STDERR_TAIL as u64);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buf = Vec::with_capacity(length.saturating_sub(start) as usize);
    if file
        .take(MAX_STDERR_TAIL as u64)
        .read_to_end(&mut buf)
        .is_err()
    {
        return String::new();
    }
    String::from_utf8_lossy(&buf).trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_tool_arguments_are_explicit_and_scoped() {
        let image = Path::new("/tmp/nilix-syz/image.img");
        assert_eq!(
            mke2fs_args(image),
            vec![
                "-q",
                "-F",
                "-t",
                "ext3",
                "-b",
                "4096",
                image.to_str().unwrap()
            ]
            .into_iter()
            .map(OsString::from)
            .collect::<Vec<_>>()
        );
        assert_eq!(
            debugfs_args(image, true, "mkdir /test"),
            vec!["-w", "-R", "mkdir /test", image.to_str().unwrap()]
                .into_iter()
                .map(OsString::from)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            e2fsck_args(image),
            vec![OsString::from("-pf"), image.as_os_str().to_owned()]
        );
    }

    #[test]
    fn unsafe_tool_and_qemu_paths_are_rejected() {
        assert!(ensure_debugfs_safe_path(Path::new("/tmp/has space/image.img")).is_err());
        assert!(ensure_debugfs_safe_path(Path::new("/tmp/quote\"/image.img")).is_err());
        assert!(ensure_qemu_safe_path(Path::new("/tmp/comma,image.img")).is_err());
        assert!(ensure_qemu_safe_path(Path::new("/tmp/safe-image.img")).is_ok());
    }

    #[test]
    fn disk_size_is_strictly_bounded() {
        let tools = Ext3Tools::default();
        assert!(Ext3Transport::new(tools.clone(), MIN_DISK_MIB - 1).is_err());
        assert!(Ext3Transport::new(tools.clone(), MIN_DISK_MIB).is_ok());
        assert!(Ext3Transport::new(tools, MAX_DISK_MIB + 1).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn prepare_and_extract_kill_hung_disk_tools_at_shared_deadline() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::Builder::new()
            .prefix("nilix-syz-deadline-")
            .tempdir_in("/tmp")
            .unwrap();
        let sleeper = temp.path().join("hung-tool.sh");
        std::fs::write(&sleeper, b"#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&sleeper, std::fs::Permissions::from_mode(0o700)).unwrap();

        let transport = Ext3Transport::new(
            Ext3Tools {
                mke2fs: sleeper.clone(),
                debugfs: sleeper.clone(),
                e2fsck: sleeper,
            },
            MIN_DISK_MIB,
        )
        .unwrap();

        let prep_dir = temp.path().join("prep");
        std::fs::create_dir_all(&prep_dir).unwrap();
        let start = Instant::now();
        let err = transport
            .prepare_until(
                &prep_dir,
                b"program-bytes",
                start + Duration::from_millis(80),
            )
            .unwrap_err();
        assert!(
            err.downcast_ref::<ExecutionDeadlineExceeded>().is_some(),
            "expected ExecutionDeadlineExceeded, got {err:#}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "hung mke2fs was not killed promptly"
        );

        let extract_dir = temp.path().join("extract");
        std::fs::create_dir_all(&extract_dir).unwrap();
        let fake_disk = extract_dir.join("disk.img");
        std::fs::write(&fake_disk, b"fake-disk-bytes").unwrap();
        let extract_start = Instant::now();
        let extract_err = transport
            .extract_result_until(
                &fake_disk,
                &extract_dir,
                extract_start + Duration::from_millis(80),
            )
            .unwrap_err();
        assert!(
            extract_err
                .downcast_ref::<ExecutionDeadlineExceeded>()
                .is_some(),
            "expected ExecutionDeadlineExceeded on extract, got {extract_err:#}"
        );
        assert!(
            extract_start.elapsed() < Duration::from_secs(3),
            "hung debugfs was not killed promptly"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_ext3_round_trip_when_e2fsprogs_is_available() {
        if !tool_available("mke2fs") || !tool_available("debugfs") || !tool_available("e2fsck") {
            return;
        }
        let temp = tempfile::Builder::new()
            .prefix("nilix-syz-test-")
            .tempdir_in("/tmp")
            .unwrap();
        let transport = Ext3Transport::new(Ext3Tools::default(), MIN_DISK_MIB).unwrap();
        let program = b"strict-test-program";
        let image = transport.prepare(temp.path(), program).unwrap();
        assert!(image.exists());
        let result = b"guest-result-to-be-authenticated-by-executor";
        let guest_output = temp.path().join("guest-output.bin");
        write_new_file(&guest_output, result).unwrap();
        run_checked_until(
            &transport.tools.debugfs,
            &debugfs_args(
                &image,
                true,
                &format!(
                    "write {} {RESULT_GUEST_PATH}",
                    utf8_path(&guest_output).unwrap()
                ),
            ),
            "simulate guest result",
            Instant::now() + DEFAULT_DISK_TOOL_TIMEOUT,
        )
        .unwrap();
        let before = image_sha256(&image).unwrap();
        let read_only_transport = Ext3Transport::new(
            Ext3Tools {
                e2fsck: temp.path().join("must-not-run-fsck"),
                ..Ext3Tools::default()
            },
            MIN_DISK_MIB,
        )
        .unwrap();
        assert_eq!(
            read_only_transport
                .extract_result(&image, temp.path())
                .unwrap(),
            result
        );
        assert_eq!(image_sha256(&image).unwrap(), before);
        assert!(read_only_transport
            .extract_result(&image, temp.path())
            .is_err());
    }

    #[cfg(target_os = "linux")]
    fn tool_available(tool: &str) -> bool {
        Command::new(tool)
            .arg("-V")
            .output()
            .map(|output| output.status.success() || !output.stderr.is_empty())
            .unwrap_or(false)
    }
}
