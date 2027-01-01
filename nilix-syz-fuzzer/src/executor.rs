use anyhow::{bail, Context, Result};
#[cfg(unix)]
use nix::sys::signal::{kill, Signal};
#[cfg(unix)]
use nix::unistd::Pid;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::disk::{ensure_qemu_safe_path, ExecutionDeadlineExceeded, Ext3Tools, Ext3Transport};
use crate::program::SyscallProgram;
use crate::protocol::{
    constant_time_eq, decode_result, encode_program, EncodedProgram, ExecutionIdentity,
    ProgramBinding,
};

const MAX_SERIAL_LOG: u64 = 4 * 1024 * 1024;
const MAX_DIAGNOSTIC_LOG: usize = 256 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(25);
const PASS_SETTLE_TIME: Duration = Duration::from_millis(75);
const PASS_EXIT_WAIT_TIME: Duration = Duration::from_secs(5);
const TERM_GRACE: Duration = Duration::from_secs(2);
pub const BASELINE_QEMU_CPU: &str = "qemu64,+smep,+smap,+umip,+rdrand,+rdtscp";
// Matches Nilix `scripts/ci/qemu-x86-64-v3.cpu`.
// Host-built musl (e.g. Ubuntu 26.04 amd64v3) may emit x86-64-v3 instructions
// (BMI1/AVX/AVX2/FMA) before main(); TCG requires XSAVEOPT with XSAVE (QEMU #4750).
pub const X86_64_V3_QEMU_CPU: &str = "qemu64,+smep,+smap,+umip,+rdrand,+rdtscp,+sse3,+ssse3,+sse4.1,+sse4.2,+popcnt,+cx16,+lahf-lm,+xsave,+xsaveopt,+avx,+avx2,+bmi1,+bmi2,+f16c,+fma,+abm,+movbe,enforce";
static NEXT_SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
pub enum ExecutionResult {
    Success(Vec<u8>),
    Crash(CrashInfo),
    /// The emulator failed before an authenticated BEGIN for this program.
    /// Keep the diagnostics, but do not attribute this failure to its syscalls.
    BootFailure(CrashInfo),
    Timeout,
    Hang,
}

#[derive(Debug)]
pub struct CrashInfo {
    pub classification: String,
    pub serial_log: String,
    pub qemu_stderr: String,
}

/// Explicit categories separating transport, result-decoding, serial mismatch,
/// and guest `NILIX_SYZ_V2_FAIL` setup/protocol rejections from post-`BEGIN`
/// guest kernel crashes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InfrastructureFailureKind {
    /// Failed to extract `/test/syz-result.bin` from the guest Ext3 image after PASS.
    ResultExtraction { detail: String },
    /// Extracted binary result failed V2 framing, identity, popcount, or HMAC checks.
    ResultDecode { detail: String },
    /// Serial `NILIX_SYZ_V2_PASS` slots or HMAC tag disagreed with the binary result.
    SerialResultMismatch,
    /// Guest executor emitted `NILIX_SYZ_V2_FAIL` (setup or protocol rejection).
    GuestProtocolFail {
        began: bool,
        stage: String,
        code: i64,
    },
}

impl InfrastructureFailureKind {
    pub fn category(&self) -> &'static str {
        match self {
            Self::ResultExtraction { .. } => "result_extraction_failure",
            Self::ResultDecode { .. } => "result_decode_error",
            Self::SerialResultMismatch => "serial_result_mismatch",
            Self::GuestProtocolFail { began: false, .. } => "guest_setup_fail",
            Self::GuestProtocolFail { began: true, .. } => "guest_protocol_fail",
        }
    }

    pub fn classification(&self) -> String {
        match self {
            Self::ResultExtraction { detail } => format!("missing_or_invalid_result: {detail}"),
            Self::ResultDecode { detail } => format!("result_protocol_violation: {detail}"),
            Self::SerialResultMismatch => "serial_result_mismatch".to_string(),
            Self::GuestProtocolFail { stage, code, .. } => {
                format!("executor_failure:{stage}:{code}")
            }
        }
    }
}

#[derive(Debug)]
pub struct InfrastructureFailure {
    pub kind: InfrastructureFailureKind,
    pub serial_log: String,
    pub qemu_stderr: String,
}

impl InfrastructureFailure {
    pub fn classification(&self) -> String {
        self.kind.classification()
    }
}

/// Structured execution result distinguishing confirmed post-`BEGIN` guest
/// crashes from infrastructure, transport, decoding, and guest setup failures.
#[derive(Debug)]
pub enum DetailedExecutionResult {
    Success(Vec<u8>),
    GuestCrash(CrashInfo),
    BootFailure(CrashInfo),
    InfrastructureFailure(InfrastructureFailure),
    Timeout,
    Hang,
}

impl DetailedExecutionResult {
    fn into_legacy_result(self) -> ExecutionResult {
        match self {
            Self::Success(cov) => ExecutionResult::Success(cov),
            Self::GuestCrash(info) => ExecutionResult::Crash(info),
            Self::BootFailure(info) => ExecutionResult::BootFailure(info),
            // Never attribute transport/extraction/protocol rejections to fuzzed syscalls as crashes.
            Self::InfrastructureFailure(failure) => ExecutionResult::BootFailure(CrashInfo {
                classification: failure.classification(),
                serial_log: failure.serial_log,
                qemu_stderr: failure.qemu_stderr,
            }),
            Self::Timeout => ExecutionResult::Timeout,
            Self::Hang => ExecutionResult::Hang,
        }
    }
}

/// Compute a single monotonic execution deadline from `now + program_timeout`,
/// safely clamped on overflow and capped by any remaining campaign deadline.
pub fn compute_execution_deadline(
    now: Instant,
    program_timeout: Duration,
    campaign_deadline: Option<Instant>,
) -> Instant {
    const MAX_CLAMP_DURATION: Duration = Duration::from_secs(365 * 24 * 3600);
    let program_deadline = now
        .checked_add(program_timeout)
        .or_else(|| now.checked_add(MAX_CLAMP_DURATION))
        .unwrap_or(now);
    match campaign_deadline {
        Some(cap) => program_deadline.min(cap),
        None => program_deadline,
    }
}

#[derive(Clone, Debug)]
pub struct QemuExecutor {
    qemu_path: PathBuf,
    kernel_path: PathBuf,
    ovmf_path: PathBuf,
    cpu_model: String,
    timeout: Duration,
    transport: Ext3Transport,
    artifact_dir: Option<PathBuf>,
    retain_successes: bool,
}

impl QemuExecutor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        qemu_path: &Path,
        kernel_path: &Path,
        ovmf_path: Option<&Path>,
        timeout_secs: u64,
        disk_mib: u64,
        tools: Ext3Tools,
    ) -> Result<Self> {
        if timeout_secs == 0 {
            bail!("per-program timeout must be positive");
        }
        if !kernel_path.is_file() {
            bail!("kernel not found: {}", kernel_path.display());
        }
        if kernel_path.file_name().and_then(|name| name.to_str()) != Some("kernel.elf") {
            bail!(
                "kernel must be named kernel.elf for the Zero-OS UEFI bootloader: {}",
                kernel_path.display()
            );
        }
        let ovmf_path = match ovmf_path {
            Some(path) => {
                if !path.is_file() {
                    bail!("OVMF firmware not found: {}", path.display());
                }
                path.to_path_buf()
            }
            None => find_ovmf()?,
        };

        Ok(Self {
            qemu_path: qemu_path.to_path_buf(),
            kernel_path: kernel_path.to_path_buf(),
            ovmf_path,
            cpu_model: X86_64_V3_QEMU_CPU.to_string(),
            timeout: Duration::from_secs(timeout_secs),
            transport: Ext3Transport::new(tools, disk_mib)?,
            artifact_dir: None,
            retain_successes: true,
        })
    }

    /// Select a named QEMU CPU profile (`"x86-64-v3"` or `"baseline"`).
    pub fn with_cpu_profile(self, profile: &str) -> Result<Self> {
        match profile {
            "x86-64-v3" => self.with_cpu_model(X86_64_V3_QEMU_CPU),
            "baseline" => self.with_cpu_model(BASELINE_QEMU_CPU),
            other => bail!("QEMU_CPU_PROFILE must be baseline or x86-64-v3, got: {other}"),
        }
    }

    /// Select the QEMU CPU profile from `QEMU_CPU_PROFILE` (default `"x86-64-v3"`).
    pub fn with_cpu_profile_from_env(self) -> Result<Self> {
        match std::env::var("QEMU_CPU_PROFILE") {
            Ok(profile) => self.with_cpu_profile(&profile),
            Err(std::env::VarError::NotPresent) => self.with_cpu_profile("x86-64-v3"),
            Err(std::env::VarError::NotUnicode(_)) => {
                bail!("QEMU_CPU_PROFILE must be valid UTF-8")
            }
        }
    }

    /// Override the `-cpu` model passed to QEMU.
    pub fn with_cpu_model(mut self, cpu_model: impl Into<String>) -> Result<Self> {
        let cpu_model = cpu_model.into();
        if cpu_model.is_empty()
            || cpu_model
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        {
            bail!("invalid QEMU CPU model: {cpu_model:?}");
        }
        self.cpu_model = cpu_model;
        Ok(self)
    }

    pub fn cpu_model(&self) -> &str {
        &self.cpu_model
    }

    /// Retain each execution's inputs, private ESP, disk and logs for a finite
    /// validation run. Normal campaigns keep the default temporary cleanup.
    pub fn with_artifact_dir(mut self, directory: PathBuf) -> Self {
        self.artifact_dir = Some(directory);
        self.retain_successes = true;
        self
    }

    /// Keep failed executions (including host/protocol errors) for private
    /// triage, while reclaiming successful guest disks during long campaigns.
    pub fn with_failure_artifact_dir(mut self, directory: PathBuf) -> Self {
        self.artifact_dir = Some(directory);
        self.retain_successes = false;
        self
    }

    pub fn execute(&self, program: &SyscallProgram) -> Result<ExecutionResult> {
        self.execute_with_deadline(program, None)
            .map(DetailedExecutionResult::into_legacy_result)
    }

    pub fn execute_detailed(&self, program: &SyscallProgram) -> Result<DetailedExecutionResult> {
        self.execute_with_deadline(program, None)
    }

    pub fn execute_with_deadline(
        &self,
        program: &SyscallProgram,
        campaign_deadline: Option<Instant>,
    ) -> Result<DetailedExecutionResult> {
        let now = Instant::now();
        let deadline = compute_execution_deadline(now, self.timeout, campaign_deadline);

        let sequence = NEXT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        if sequence == u64::MAX {
            bail!("execution sequence space exhausted");
        }
        let encoded = encode_program(program, &ExecutionIdentity::random(sequence))?;

        let mut builder = tempfile::Builder::new();
        builder.prefix("nilix-syz-v2-");
        let temp_dir = match &self.artifact_dir {
            Some(root) => {
                std::fs::create_dir_all(root).context("failed to create artifact root")?;
                builder.tempdir_in(root)
            }
            None => builder.tempdir(),
        }
        .context("failed to create per-execution temporary directory")?;
        let work_dir = temp_dir.path().to_path_buf();
        let result = self.execute_in(&encoded, &work_dir, deadline, campaign_deadline);
        if self.artifact_dir.is_some()
            && (self.retain_successes || !matches!(result, Ok(DetailedExecutionResult::Success(_))))
        {
            // Keep the raw evidence even if writing the diagnostic receipt fails.
            let _ = temp_dir.keep();
            std::fs::write(work_dir.join("program.json"), serde_json::to_vec(program)?)
                .context("failed to retain the submitted syscall program")?;
            let receipt = execution_receipt(&result, &encoded.binding, &work_dir);
            std::fs::write(
                work_dir.join("outcome.json"),
                serde_json::to_vec_pretty(&receipt)?,
            )
            .context("failed to write private execution outcome")?;
            eprintln!("NILIX_SYZ_ARTIFACTS {}", work_dir.display());
        }
        result
    }

    fn execute_in(
        &self,
        encoded: &EncodedProgram,
        work_dir: &Path,
        deadline: Instant,
        campaign_deadline: Option<Instant>,
    ) -> Result<DetailedExecutionResult> {
        let serial_path = work_dir.join("serial.log");
        let stderr_path = work_dir.join("qemu.stderr");
        File::create(&serial_path).context("failed to create serial log")?;
        let stderr_file = File::create(&stderr_path).context("failed to create QEMU stderr log")?;

        if Instant::now() >= deadline {
            return Ok(DetailedExecutionResult::Timeout);
        }

        let disk_path = match self
            .transport
            .prepare_until(work_dir, &encoded.bytes, deadline)
        {
            Ok(path) => path,
            Err(err) if err.downcast_ref::<ExecutionDeadlineExceeded>().is_some() => {
                return Ok(DetailedExecutionResult::Timeout);
            }
            Err(err) => {
                return Err(err).context("failed to prepare fresh syz Ext3 transport");
            }
        };

        let source_esp = self
            .kernel_path
            .parent()
            .context("kernel path has no parent directory")?;
        // QEMU's writable FAT backend/OVMF modifies NvVars. Never share the
        // source ESP between programs or workers, and never reuse stale state.
        let esp_dir = work_dir.join("esp");
        std::fs::create_dir_all(esp_dir.join("EFI/BOOT"))?;
        std::fs::copy(&self.kernel_path, esp_dir.join("kernel.elf"))
            .context("failed to copy the guest kernel")?;
        std::fs::copy(
            source_esp.join("EFI/BOOT/BOOTX64.EFI"),
            esp_dir.join("EFI/BOOT/BOOTX64.EFI"),
        )
        .context("missing UEFI bootloader; run make build-syz-kcov")?;
        ensure_qemu_safe_path(&esp_dir)?;
        ensure_qemu_safe_path(&disk_path)?;
        ensure_qemu_safe_path(&serial_path)?;

        if Instant::now() >= deadline {
            return Ok(DetailedExecutionResult::Timeout);
        }

        let args = qemu_args(
            &self.ovmf_path,
            &esp_dir,
            &disk_path,
            &serial_path,
            &self.cpu_model,
        )?;
        if self.artifact_dir.is_some() {
            std::fs::write(
                work_dir.join("qemu-command.json"),
                serde_json::to_vec(&args)?,
            )?;
        }
        let mut child = Command::new(&self.qemu_path)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .with_context(|| format!("failed to spawn {}", self.qemu_path.display()))?;
        if self.artifact_dir.is_some() {
            eprintln!(
                "NILIX_SYZ_QEMU_STARTED pid={} artifacts={}",
                child.id(),
                work_dir.display()
            );
        }

        let observation = observe_execution_until(
            &mut child,
            &serial_path,
            &encoded.binding,
            deadline,
            campaign_deadline,
        )?;

        let serial_log = read_bounded_text(&serial_path, MAX_SERIAL_LOG as usize);
        let qemu_stderr = read_bounded_text(&stderr_path, MAX_DIAGNOSTIC_LOG);

        match observation {
            Observation::Pass(marker) => {
                let result_bytes = match self
                    .transport
                    .extract_result_until(&disk_path, work_dir, deadline)
                {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        return Ok(DetailedExecutionResult::InfrastructureFailure(
                            InfrastructureFailure {
                                kind: InfrastructureFailureKind::ResultExtraction {
                                    detail: format!("{error:#}"),
                                },
                                serial_log,
                                qemu_stderr,
                            },
                        ));
                    }
                };
                let decoded = match decode_result(&result_bytes, &encoded.binding) {
                    Ok(result) => result,
                    Err(error) => {
                        return Ok(DetailedExecutionResult::InfrastructureFailure(
                            InfrastructureFailure {
                                kind: InfrastructureFailureKind::ResultDecode {
                                    detail: format!("{error:#}"),
                                },
                                serial_log,
                                qemu_stderr,
                            },
                        ));
                    }
                };
                if marker.occupied_slot_count != decoded.occupied_slot_count
                    || !constant_time_eq(&marker.tag, &decoded.tag)
                {
                    return Ok(DetailedExecutionResult::InfrastructureFailure(
                        InfrastructureFailure {
                            kind: InfrastructureFailureKind::SerialResultMismatch,
                            serial_log,
                            qemu_stderr,
                        },
                    ));
                }
                // Emit semantic evidence only AFTER binary authentication and
                // serial/binary identity matching. Coverage alone is not behavior.
                std::fs::write(
                    work_dir.join("authenticated-returns.json"),
                    serde_json::to_vec(&serde_json::json!({
                        "sequence": encoded.binding.sequence_hex(),
                        "run": encoded.binding.run_hex(),
                        "program": encoded.binding.program_hex(),
                        "returns": decoded.returns,
                    }))?,
                )?;
                Ok(DetailedExecutionResult::Success(decoded.coverage))
            }
            Observation::GuestFailure { began, stage, code } => Ok(
                DetailedExecutionResult::InfrastructureFailure(InfrastructureFailure {
                    kind: InfrastructureFailureKind::GuestProtocolFail { began, stage, code },
                    serial_log,
                    qemu_stderr,
                }),
            ),
            Observation::Crash(classification) => {
                Ok(DetailedExecutionResult::GuestCrash(CrashInfo {
                    classification,
                    serial_log,
                    qemu_stderr,
                }))
            }
            Observation::BootFailure(classification) => {
                Ok(DetailedExecutionResult::BootFailure(CrashInfo {
                    classification,
                    serial_log,
                    qemu_stderr,
                }))
            }
            Observation::Timeout { began: false } => Ok(DetailedExecutionResult::Timeout),
            Observation::Timeout { began: true } => Ok(DetailedExecutionResult::Hang),
        }
    }
}

fn execution_receipt(
    result: &Result<DetailedExecutionResult>,
    binding: &ProgramBinding,
    work_dir: &Path,
) -> serde_json::Value {
    let (outcome, classification) = match result {
        Ok(DetailedExecutionResult::Success(_)) => ("success", String::new()),
        Ok(DetailedExecutionResult::GuestCrash(info)) => ("crash", info.classification.clone()),
        Ok(DetailedExecutionResult::BootFailure(info)) => {
            ("boot_failure", info.classification.clone())
        }
        Ok(DetailedExecutionResult::InfrastructureFailure(failure)) => {
            ("infrastructure_failure", failure.classification())
        }
        Ok(DetailedExecutionResult::Timeout) => ("boot_timeout", String::new()),
        Ok(DetailedExecutionResult::Hang) => ("guest_hang", String::new()),
        // An execution error is not, by itself, proof of a kernel defect.
        Err(error) => ("execution_error", format!("{error:#}")),
    };
    let guest_began = SerialMonitor::open(&work_dir.join("serial.log"), binding)
        .and_then(|mut serial| {
            serial.poll()?;
            Ok(serial.tracker.began)
        })
        .ok();
    serde_json::json!({
        "schema": "nilix-private-execution-v1",
        "sequence": binding.sequence_hex(),
        "run": binding.run_hex(),
        "program": binding.program_hex(),
        "outcome": outcome,
        "classification": classification,
        "guest_began": guest_began,
    })
}

#[derive(Debug)]
enum Observation {
    Pass(PassMarker),
    GuestFailure {
        began: bool,
        stage: String,
        code: i64,
    },
    Crash(String),
    BootFailure(String),
    Timeout {
        began: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PassMarker {
    occupied_slot_count: u32,
    tag: [u8; 32],
}

#[derive(Debug)]
struct FailureMarker {
    began: bool,
    stage: String,
    code: i64,
}

#[derive(Debug)]
struct MarkerTracker<'a> {
    binding: &'a ProgramBinding,
    began: bool,
    pass: Option<PassMarker>,
    failure: Option<FailureMarker>,
    ci_exit_code: Option<i32>,
}

impl<'a> MarkerTracker<'a> {
    fn new(binding: &'a ProgramBinding) -> Self {
        Self {
            binding,
            began: false,
            pass: None,
            failure: None,
            ci_exit_code: None,
        }
    }

    fn process_line(&mut self, line: &[u8]) -> Result<()> {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.windows(b"CI-EXIT".len()).any(|w| w == b"CI-EXIT") {
            let code = parse_ci_exit_code(line)
                .ok_or_else(|| anyhow::anyhow!("malformed CI-EXIT marker"))?;
            if self.ci_exit_code.is_some() {
                bail!("duplicate CI-EXIT marker");
            }
            self.ci_exit_code = Some(code);
            return Ok(());
        }
        if !line.starts_with(b"NILIX_SYZ_V2_") {
            return Ok(());
        }
        let line = std::str::from_utf8(line).context("syz marker is not valid UTF-8")?;
        if line.starts_with("NILIX_SYZ_V2_BEGIN ") {
            self.process_begin(line)
        } else if line.starts_with("NILIX_SYZ_V2_PASS ") {
            self.process_pass(line)
        } else if line.starts_with("NILIX_SYZ_V2_FAIL ") {
            self.process_failure(line)
        } else {
            bail!("unknown syz marker type");
        }
    }

    fn process_begin(&mut self, line: &str) -> Result<()> {
        if self.began || self.pass.is_some() || self.failure.is_some() {
            bail!("duplicate or out-of-order BEGIN marker");
        }
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        if fields.len() != 4 || fields[0] != "NILIX_SYZ_V2_BEGIN" {
            bail!("malformed BEGIN marker");
        }
        require_identity(fields[1], fields[2], fields[3], self.binding)?;
        self.began = true;
        Ok(())
    }

    fn process_pass(&mut self, line: &str) -> Result<()> {
        if !self.began
            || self.pass.is_some()
            || self.failure.is_some()
            || self.ci_exit_code.is_some()
        {
            bail!("duplicate or out-of-order PASS marker");
        }
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        if fields.len() != 6 || fields[0] != "NILIX_SYZ_V2_PASS" {
            bail!("malformed PASS marker");
        }
        require_identity(fields[1], fields[2], fields[3], self.binding)?;
        let slots_text = field_value(fields[4], "slots")?;
        let occupied_slot_count: u32 = slots_text
            .parse()
            .context("invalid PASS occupied-slot count")?;
        if occupied_slot_count.to_string() != slots_text {
            bail!("PASS occupied-slot count is non-canonical");
        }
        let tag = parse_hex_array::<32>(field_value(fields[5], "tag")?, "PASS tag")?;
        self.pass = Some(PassMarker {
            occupied_slot_count,
            tag,
        });
        Ok(())
    }

    fn process_failure(&mut self, line: &str) -> Result<()> {
        if self.pass.is_some() || self.failure.is_some() {
            bail!("duplicate or out-of-order FAIL marker");
        }
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        if fields.len() != 6 || fields[0] != "NILIX_SYZ_V2_FAIL" {
            bail!("malformed FAIL marker");
        }
        if self.began {
            require_identity(fields[1], fields[2], fields[3], self.binding)?;
        } else if fields[1] != "seq=none" || fields[2] != "run=none" || fields[3] != "program=none"
        {
            bail!("pre-BEGIN FAIL marker must not claim an execution identity");
        }
        let stage = field_value(fields[4], "stage")?;
        if stage.is_empty()
            || stage.len() > 48
            || !stage
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        {
            bail!("FAIL stage token is non-canonical");
        }
        let code_text = field_value(fields[5], "code")?;
        let code: i64 = code_text.parse().context("invalid FAIL code")?;
        if code.to_string() != code_text {
            bail!("FAIL code is non-canonical");
        }
        self.failure = Some(FailureMarker {
            began: self.began,
            stage: stage.to_string(),
            code,
        });
        Ok(())
    }
}

struct SerialMonitor<'a> {
    file: File,
    offset: u64,
    partial: Vec<u8>,
    recent: Vec<u8>,
    fatal: Option<String>,
    tracker: MarkerTracker<'a>,
}

impl<'a> SerialMonitor<'a> {
    fn open(path: &Path, binding: &'a ProgramBinding) -> Result<Self> {
        Ok(Self {
            file: OpenOptions::new()
                .read(true)
                .open(path)
                .with_context(|| format!("failed to open {}", path.display()))?,
            offset: 0,
            partial: Vec::new(),
            recent: Vec::new(),
            fatal: None,
            tracker: MarkerTracker::new(binding),
        })
    }

    fn poll(&mut self) -> Result<()> {
        let length = self.file.metadata()?.len();
        if length < self.offset {
            bail!("serial log was truncated while QEMU was running");
        }
        if length > MAX_SERIAL_LOG {
            bail!("serial log exceeded the {MAX_SERIAL_LOG}-byte limit");
        }
        if length == self.offset {
            return Ok(());
        }

        self.file.seek(SeekFrom::Start(self.offset))?;
        let mut new_bytes = Vec::with_capacity((length - self.offset) as usize);
        // QEMU may append after metadata(). Only consume this snapshot, and
        // advance by bytes actually read so a later poll cannot replay markers.
        (&mut self.file)
            .take(length - self.offset)
            .read_to_end(&mut new_bytes)?;
        self.offset += new_bytes.len() as u64;
        self.recent.extend_from_slice(&new_bytes);
        if self.fatal.is_none() {
            self.fatal = classify_fatal(&self.recent);
        }
        if self.recent.len() > MAX_DIAGNOSTIC_LOG {
            let excess = self.recent.len() - MAX_DIAGNOSTIC_LOG;
            self.recent.drain(..excess);
        }
        self.partial.extend_from_slice(&new_bytes);

        if let Some(newline) = self.partial.iter().rposition(|byte| *byte == b'\n') {
            for line in self.partial[..newline].split(|byte| *byte == b'\n') {
                self.tracker.process_line(line)?;
            }
            self.partial.drain(..=newline);
        }
        Ok(())
    }

    fn crash_classification(&self) -> Option<String> {
        self.fatal.clone()
    }
}

fn parse_ci_exit_code(line: &[u8]) -> Option<i32> {
    let text = std::str::from_utf8(line).ok()?;
    let rest = text.trim_end().strip_prefix("CI-EXIT pid=1 code=")?;
    let code_text = rest.strip_suffix(" stage=teardown-complete")?;
    let code: i32 = code_text.parse().ok()?;
    if code.to_string() != code_text {
        return None;
    }
    Some(code)
}

fn is_unterminated_protocol_or_exit(partial: &[u8]) -> bool {
    partial.starts_with(b"NILIX_SYZ_V2_")
        || b"NILIX_SYZ_V2_".starts_with(partial)
        || partial.starts_with(b"CI-EXIT")
        || (partial.len() >= 3 && b"CI-EXIT".starts_with(partial))
        || partial.windows(b"CI-EXIT".len()).any(|w| w == b"CI-EXIT")
}

fn classify_fatal(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    if text.contains("KERNEL PANIC") || text.contains("kernel panicked") {
        Some("kernel_panic".to_string())
    } else if text.contains("triple fault") {
        Some("triple_fault".to_string())
    } else if text.contains("page fault") {
        Some("page_fault".to_string())
    } else {
        None
    }
}

/// Reap first, then validate the complete immutable serial log and exit status.
/// A provisional PASS never overrides a failure during emulator shutdown.
#[cfg(test)]
fn observe_execution(
    child: &mut Child,
    serial_path: &Path,
    binding: &ProgramBinding,
    timeout: Duration,
) -> Result<Observation> {
    let deadline = compute_execution_deadline(Instant::now(), timeout, None);
    observe_execution_until(child, serial_path, binding, deadline, None)
}

fn observe_execution_until(
    child: &mut Child,
    serial_path: &Path,
    binding: &ProgramBinding,
    deadline: Instant,
    campaign_deadline: Option<Instant>,
) -> Result<Observation> {
    let provisional = monitor_execution_until(child, serial_path, binding, deadline);
    let termination =
        terminate_qemu(child, campaign_deadline).context("failed to stop QEMU cleanly")?;
    let provisional = provisional?;
    let mut final_serial = SerialMonitor::open(serial_path, binding)?;
    final_serial
        .poll()
        .context("invalid serial protocol after QEMU exit")?;
    if !final_serial.partial.is_empty() && is_unterminated_protocol_or_exit(&final_serial.partial) {
        bail!("unterminated protocol or CI-EXIT marker after QEMU exit");
    }
    if let Some(reason) = final_serial.crash_classification() {
        return Ok(classify_observed_crash(reason, final_serial.tracker.began));
    }
    if !termination.expected() {
        return Ok(classify_observed_crash(
            classify_early_exit(termination.status, final_serial.tracker.began),
            final_serial.tracker.began,
        ));
    }
    if let Some(failure) = final_serial.tracker.failure {
        return Ok(Observation::GuestFailure {
            began: failure.began,
            stage: failure.stage,
            code: failure.code,
        });
    }
    if let Some(code) = final_serial.tracker.ci_exit_code {
        if code != 0 {
            return Ok(classify_observed_crash(
                format!("unexpected_ci_exit_code:{code}"),
                final_serial.tracker.began,
            ));
        }
    }
    if let Observation::Pass(ref pass) = provisional {
        if final_serial.tracker.pass.as_ref() != Some(pass) {
            bail!("final serial completion differs from the observed PASS");
        }
        if final_serial.tracker.ci_exit_code != Some(0) {
            return Ok(Observation::Crash("incomplete_pid1_teardown".to_string()));
        }
    }
    // Reclassify only after QEMU has been reaped and the complete serial log
    // has passed identity/protocol validation. A malformed or foreign BEGIN
    // remains an error; a late BEGIN must never hide a post-BEGIN crash.
    match provisional {
        Observation::Crash(reason) => {
            Ok(classify_observed_crash(reason, final_serial.tracker.began))
        }
        Observation::Timeout { .. } => Ok(Observation::Timeout {
            began: final_serial.tracker.began,
        }),
        other => Ok(other),
    }
}

fn classify_observed_crash(reason: String, began: bool) -> Observation {
    if began {
        Observation::Crash(reason)
    } else {
        Observation::BootFailure(reason)
    }
}

fn monitor_execution_until(
    child: &mut Child,
    serial_path: &Path,
    binding: &ProgramBinding,
    deadline: Instant,
) -> Result<Observation> {
    let mut serial = SerialMonitor::open(serial_path, binding)?;
    loop {
        serial.poll().context("invalid serial protocol")?;

        if let Some(failure) = serial.tracker.failure.take() {
            return Ok(Observation::GuestFailure {
                began: failure.began,
                stage: failure.stage,
                code: failure.code,
            });
        }
        if let Some(classification) = serial.crash_classification() {
            return Ok(Observation::Crash(classification));
        }
        if let Some(pass) = serial.tracker.pass.clone() {
            // Wait for PID 1 teardown (`CI-EXIT`) so kernel `invoke_vfs_shutdown_sync()`
            // finishes flushing and checkpointing before QEMU receives SIGTERM,
            // capped strictly by the shared execution/campaign deadline.
            let now = Instant::now();
            let exit_wait = deadline
                .saturating_duration_since(now)
                .min(PASS_EXIT_WAIT_TIME);
            let exit_deadline = now + exit_wait;
            let mut exited_cleanly = false;
            loop {
                if serial.tracker.failure.is_some() {
                    bail!("FAIL marker followed PASS");
                }
                if let Some(classification) = serial.crash_classification() {
                    return Ok(Observation::Crash(classification));
                }
                if let Some(code) = serial.tracker.ci_exit_code {
                    if code != 0 {
                        return Ok(Observation::Crash(format!(
                            "unexpected_ci_exit_code:{code}"
                        )));
                    }
                    break;
                }
                if let Some(status) = child.try_wait().context("failed to poll QEMU after PASS")? {
                    serial
                        .poll()
                        .context("invalid final serial protocol after PASS")?;
                    if serial.tracker.failure.is_some() {
                        bail!("FAIL marker followed PASS");
                    }
                    if let Some(classification) = serial.crash_classification() {
                        return Ok(Observation::Crash(classification));
                    }
                    if let Some(code) = serial.tracker.ci_exit_code {
                        if code != 0 {
                            return Ok(Observation::Crash(format!(
                                "unexpected_ci_exit_code:{code}"
                            )));
                        }
                    }
                    if !status.success() {
                        return Ok(Observation::Crash(classify_early_exit(status, true)));
                    }
                    exited_cleanly = true;
                    break;
                }
                let now = Instant::now();
                if now >= exit_deadline {
                    break;
                }
                std::thread::sleep(POLL_INTERVAL.min(exit_deadline - now));
                serial
                    .poll()
                    .context("invalid serial protocol after PASS")?;
            }
            if !exited_cleanly {
                let settle = deadline
                    .saturating_duration_since(Instant::now())
                    .min(PASS_SETTLE_TIME);
                if !settle.is_zero() {
                    std::thread::sleep(settle);
                }
                serial
                    .poll()
                    .context("invalid serial protocol after PASS")?;
                if serial.tracker.failure.is_some() {
                    bail!("FAIL marker followed PASS");
                }
                if let Some(classification) = serial.crash_classification() {
                    return Ok(Observation::Crash(classification));
                }
                if let Some(code) = serial.tracker.ci_exit_code {
                    if code != 0 {
                        return Ok(Observation::Crash(format!(
                            "unexpected_ci_exit_code:{code}"
                        )));
                    }
                }
                if let Some(status) = child.try_wait().context("failed to poll QEMU after PASS")? {
                    if !status.success() {
                        return Ok(Observation::Crash(classify_early_exit(status, true)));
                    }
                }
            }
            return Ok(Observation::Pass(pass));
        }
        if let Some(status) = child.try_wait().context("failed to poll QEMU")? {
            serial.poll().context("invalid final serial protocol")?;
            if let Some(classification) = serial.crash_classification() {
                return Ok(Observation::Crash(classification));
            }
            if !status.success() {
                return Ok(Observation::Crash(classify_early_exit(
                    status,
                    serial.tracker.began,
                )));
            }
            if let Some(failure) = serial.tracker.failure.take() {
                return Ok(Observation::GuestFailure {
                    began: failure.began,
                    stage: failure.stage,
                    code: failure.code,
                });
            }
            if let Some(pass) = serial.tracker.pass.clone() {
                return Ok(Observation::Pass(pass));
            }
            return Ok(Observation::Crash(classify_early_exit(
                status,
                serial.tracker.began,
            )));
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(Observation::Timeout {
                began: serial.tracker.began,
            });
        }
        std::thread::sleep(POLL_INTERVAL.min(deadline - now));
    }
}

struct Termination {
    status: ExitStatus,
    term_sent: bool,
    kill_sent: bool,
}

impl Termination {
    fn expected(&self) -> bool {
        if self.status.success() {
            return true;
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            (self.term_sent && self.status.signal() == Some(Signal::SIGTERM as i32))
                || (self.kill_sent && self.status.signal() == Some(Signal::SIGKILL as i32))
        }
        #[cfg(not(unix))]
        {
            self.kill_sent
        }
    }
}

fn terminate_qemu(child: &mut Child, campaign_deadline: Option<Instant>) -> Result<Termination> {
    if let Some(status) = child.try_wait()? {
        return Ok(Termination {
            status,
            term_sent: false,
            kill_sent: false,
        });
    }
    #[cfg(not(unix))]
    {
        let _ = campaign_deadline;
        child.kill().context("failed to terminate QEMU")?;
        let status = child.wait().context("failed to reap QEMU")?;
        Ok(Termination {
            status,
            term_sent: false,
            kill_sent: true,
        })
    }

    #[cfg(unix)]
    {
        let pid = Pid::from_raw(i32::try_from(child.id()).context("QEMU PID exceeds i32")?);
        let term_sent = kill(pid, Signal::SIGTERM).is_ok();
        let default_grace = Instant::now() + TERM_GRACE;
        let grace_deadline = match campaign_deadline {
            Some(cap) => default_grace.min(cap),
            None => default_grace,
        };
        while Instant::now() < grace_deadline {
            if let Some(status) = child.try_wait()? {
                return Ok(Termination {
                    status,
                    term_sent,
                    kill_sent: false,
                });
            }
            let now = Instant::now();
            if now >= grace_deadline {
                break;
            }
            std::thread::sleep(POLL_INTERVAL.min(grace_deadline - now));
        }
        if let Some(status) = child.try_wait()? {
            return Ok(Termination {
                status,
                term_sent,
                kill_sent: false,
            });
        }
        let kill_sent = kill(pid, Signal::SIGKILL).is_ok();
        let status = child.wait().context("failed to reap QEMU after SIGKILL")?;
        Ok(Termination {
            status,
            term_sent,
            kill_sent,
        })
    }
}

fn qemu_args(
    ovmf: &Path,
    esp_dir: &Path,
    disk: &Path,
    serial: &Path,
    cpu_model: &str,
) -> Result<Vec<String>> {
    for path in [ovmf, esp_dir, disk, serial] {
        ensure_qemu_safe_path(path)?;
    }
    let ovmf = utf8_path(ovmf)?;
    let esp_dir = utf8_path(esp_dir)?;
    let disk = utf8_path(disk)?;
    let serial = utf8_path(serial)?;
    Ok(vec![
        "-bios".into(),
        ovmf.into(),
        "-drive".into(),
        // OVMF can write to the ESP. Keep those writes in this drive's overlay;
        // the separate result disk must remain persistent for extraction.
        format!("format=raw,file=fat:{esp_dir},snapshot=on"),
        "-drive".into(),
        // Writeback matches the block path used by the kernel runtime gates
        // and avoids QEMU 8.x direct-I/O alignment differences on Ext3.
        format!("if=none,file={disk},format=raw,id=syzdisk,cache=writeback"),
        "-device".into(),
        "virtio-blk-pci,drive=syzdisk".into(),
        "-m".into(),
        "512M".into(),
        "-smp".into(),
        "1".into(),
        "-cpu".into(),
        cpu_model.into(),
        "-nic".into(),
        "none".into(),
        "-serial".into(),
        format!("file:{serial}"),
        "-monitor".into(),
        "none".into(),
        "-display".into(),
        "none".into(),
        "-no-reboot".into(),
        "-no-shutdown".into(),
    ])
}

fn require_identity(
    sequence_field: &str,
    run_field: &str,
    program_field: &str,
    binding: &ProgramBinding,
) -> Result<()> {
    if field_value(sequence_field, "seq")? != binding.sequence_hex()
        || field_value(run_field, "run")? != binding.run_hex()
        || field_value(program_field, "program")? != binding.program_hex()
    {
        bail!("serial marker identity does not match the submitted program");
    }
    Ok(())
}

fn field_value<'a>(field: &'a str, name: &str) -> Result<&'a str> {
    field
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix('='))
        .filter(|value| !value.is_empty())
        .with_context(|| format!("missing or malformed {name} field"))
}

fn parse_hex_array<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("{label} is not canonical lowercase hexadecimal");
    }
    let decoded = hex::decode(value).with_context(|| format!("invalid {label}"))?;
    Ok(decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid {label} length"))?)
}

fn classify_early_exit(status: ExitStatus, began: bool) -> String {
    if began {
        format!("qemu_exit_after_begin:{status}")
    } else {
        format!("boot_failure:{status}")
    }
}

fn find_ovmf() -> Result<PathBuf> {
    let candidates = [
        "/usr/share/qemu/OVMF.fd",
        "/usr/share/ovmf/OVMF.fd",
        "/usr/share/OVMF/OVMF_CODE.fd",
        "/usr/share/OVMF/OVMF_CODE_4M.fd",
    ];
    candidates
        .into_iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
        .context("OVMF firmware not found; pass --ovmf explicitly")
}

fn utf8_path(path: &Path) -> Result<&str> {
    path.to_str()
        .with_context(|| format!("path is not valid UTF-8: {}", path.display()))
}

fn read_bounded_text(path: &Path, maximum: usize) -> String {
    if maximum == 0 {
        return String::new();
    }

    // Do not read an untrusted QEMU log in full just to retain its tail.  Seek
    // from the end and cap the allocation/read itself at `maximum`.
    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    let Ok(length) = file.metadata().map(|metadata| metadata.len()) else {
        return String::new();
    };
    let start = length.saturating_sub(maximum as u64);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }

    let mut data = Vec::with_capacity(length.saturating_sub(start).min(maximum as u64) as usize);
    if file.take(maximum as u64).read_to_end(&mut data).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&data).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::{Syscall, SyscallProgram, SYS_GETPID};
    use crate::protocol::{encode_program, ExecutionIdentity};

    fn binding() -> ProgramBinding {
        encode_program(
            &SyscallProgram {
                syscalls: vec![Syscall {
                    number: SYS_GETPID,
                    args: vec![],
                }],
            },
            &ExecutionIdentity::random(0x42),
        )
        .unwrap()
        .binding
    }

    #[test]
    fn marker_state_machine_accepts_one_matching_begin_and_pass() {
        let binding = binding();
        let mut tracker = MarkerTracker::new(&binding);
        tracker
            .process_line(
                format!(
                    "NILIX_SYZ_V2_BEGIN seq={} run={} program={}",
                    binding.sequence_hex(),
                    binding.run_hex(),
                    binding.program_hex()
                )
                .as_bytes(),
            )
            .unwrap();
        tracker
            .process_line(
                format!(
                    "NILIX_SYZ_V2_PASS seq={} run={} program={} slots=3 tag={}",
                    binding.sequence_hex(),
                    binding.run_hex(),
                    binding.program_hex(),
                    "11".repeat(32)
                )
                .as_bytes(),
            )
            .unwrap();
        assert_eq!(tracker.pass.unwrap().occupied_slot_count, 3);
    }

    #[test]
    fn marker_state_machine_accepts_authenticated_zero_coverage() {
        let binding = binding();
        let mut tracker = MarkerTracker::new(&binding);
        tracker
            .process_line(
                format!(
                    "NILIX_SYZ_V2_BEGIN seq={} run={} program={}",
                    binding.sequence_hex(),
                    binding.run_hex(),
                    binding.program_hex()
                )
                .as_bytes(),
            )
            .unwrap();
        tracker
            .process_line(
                format!(
                    "NILIX_SYZ_V2_PASS seq={} run={} program={} slots=0 tag={}",
                    binding.sequence_hex(),
                    binding.run_hex(),
                    binding.program_hex(),
                    "22".repeat(32)
                )
                .as_bytes(),
            )
            .unwrap();
        assert_eq!(tracker.pass.unwrap().occupied_slot_count, 0);
    }

    #[test]
    fn marker_state_machine_rejects_spoofing_duplicates_and_bad_order() {
        let binding = binding();
        let pass = format!(
            "NILIX_SYZ_V2_PASS seq={} run={} program={} slots=1 tag={}",
            binding.sequence_hex(),
            binding.run_hex(),
            binding.program_hex(),
            "00".repeat(32)
        );
        let mut tracker = MarkerTracker::new(&binding);
        assert!(tracker.process_line(pass.as_bytes()).is_err());

        let begin = format!(
            "NILIX_SYZ_V2_BEGIN seq={} run={} program={}",
            binding.sequence_hex(),
            binding.run_hex(),
            binding.program_hex()
        );
        tracker.process_line(begin.as_bytes()).unwrap();
        assert!(tracker.process_line(begin.as_bytes()).is_err());

        let mut mismatch = MarkerTracker::new(&binding);
        let bad = begin.replace("seq=0000000000000042", "seq=0000000000000043");
        assert!(mismatch.process_line(bad.as_bytes()).is_err());
    }

    #[test]
    fn marker_state_machine_rejects_legacy_edge_field() {
        let binding = binding();
        let mut tracker = MarkerTracker::new(&binding);
        let begin = format!(
            "NILIX_SYZ_V2_BEGIN seq={} run={} program={}",
            binding.sequence_hex(),
            binding.run_hex(),
            binding.program_hex()
        );
        tracker.process_line(begin.as_bytes()).unwrap();
        let legacy = format!(
            "NILIX_SYZ_V2_PASS seq={} run={} program={} edges=1 tag={}",
            binding.sequence_hex(),
            binding.run_hex(),
            binding.program_hex(),
            "11".repeat(32)
        );
        assert!(tracker.process_line(legacy.as_bytes()).is_err());
    }

    #[test]
    fn pre_begin_failure_must_be_identity_free() {
        let binding = binding();
        let mut tracker = MarkerTracker::new(&binding);
        tracker
            .process_line(
                b"NILIX_SYZ_V2_FAIL seq=none run=none program=none stage=read_input code=-5",
            )
            .unwrap();
        assert_eq!(tracker.failure.unwrap().stage, "read_input");
    }

    #[cfg(unix)]
    fn markers(binding: &ProgramBinding, pass: bool) -> String {
        let mut text = format!(
            "NILIX_SYZ_V2_BEGIN seq={} run={} program={}\n",
            binding.sequence_hex(),
            binding.run_hex(),
            binding.program_hex()
        );
        if pass {
            text.push_str(&format!(
                "NILIX_SYZ_V2_PASS seq={} run={} program={} slots=1 tag={}\n",
                binding.sequence_hex(),
                binding.run_hex(),
                binding.program_hex(),
                "11".repeat(32)
            ));
        }
        text
    }

    // These tests run the production monitor against real host child processes.
    // Their synthetic serial logs exercise classification, not guest execution.
    #[cfg(unix)]
    fn observe_fixture(log: &str, binding: &ProgramBinding, exit: bool) -> Result<Observation> {
        let directory = tempfile::tempdir()?;
        let serial = directory.path().join("serial.log");
        std::fs::write(&serial, log)?;
        let mut child = Command::new("sh")
            .args(["-c", if exit { "exit 7" } else { "exec sleep 10" }])
            .spawn()?;
        if exit {
            child.wait()?;
        }
        let result = observe_execution(&mut child, &serial, binding, Duration::from_millis(100));
        assert!(child.try_wait()?.is_some(), "fixture child must be reaped");
        result
    }

    #[test]
    #[cfg(unix)]
    fn real_child_timeout_distinguishes_boot_from_guest_hang() {
        let binding = binding();
        assert!(matches!(
            observe_fixture("", &binding, false).unwrap(),
            Observation::Timeout { began: false }
        ));
        assert!(matches!(
            observe_fixture(&markers(&binding, false), &binding, false).unwrap(),
            Observation::Timeout { began: true }
        ));
    }

    #[test]
    #[cfg(unix)]
    fn abnormal_process_exit_never_passes_even_with_a_valid_pass_marker() {
        let binding = binding();
        let Observation::BootFailure(reason) = observe_fixture("", &binding, true).unwrap() else {
            panic!("pre-BEGIN exit must be a boot failure");
        };
        assert!(reason.contains("exit status: 7"));
        for log in [markers(&binding, false), markers(&binding, true)] {
            let Observation::Crash(classification) = observe_fixture(&log, &binding, true).unwrap()
            else {
                panic!("nonzero process exit must be a crash");
            };
            assert!(classification.contains("exit status: 7"));
        }
    }

    #[test]
    #[cfg(unix)]
    fn pre_begin_panic_is_a_boot_failure_but_post_begin_panic_is_a_crash() {
        let binding = binding();
        let panic_log = "Block layer initialized\n[PF ENTRY] err=0x0\nKERNEL PANIC\n";
        assert!(matches!(
            observe_fixture(panic_log, &binding, false).unwrap(),
            Observation::BootFailure(reason) if reason == "kernel_panic"
        ));
        let log = format!("{}{panic_log}", markers(&binding, false));
        assert!(matches!(
            observe_fixture(&log, &binding, false).unwrap(),
            Observation::Crash(reason) if reason == "kernel_panic"
        ));
        let foreign = log.replace("seq=0000000000000042", "seq=0000000000000043");
        assert!(observe_fixture(&foreign, &binding, false).is_err());
    }

    #[cfg(unix)]
    fn markers_with_ci_exit(binding: &ProgramBinding) -> String {
        format!(
            "{}CI-EXIT pid=1 code=0 stage=teardown-complete\n",
            markers(binding, true)
        )
    }

    #[test]
    #[cfg(unix)]
    fn panic_after_pass_overrides_success_and_live_pass_is_observed() {
        let binding = binding();
        let pass = markers_with_ci_exit(&binding);
        assert!(matches!(
            observe_fixture(&pass, &binding, false).unwrap(),
            Observation::Pass(_)
        ));
        let log = format!("{pass}KERNEL PANIC\n");
        assert!(
            matches!(observe_fixture(&log, &binding, false).unwrap(), Observation::Crash(reason) if reason == "kernel_panic")
        );
    }

    #[test]
    #[cfg(unix)]
    fn malformed_serial_is_an_error_and_the_process_is_stopped() {
        let binding = binding();
        assert!(observe_fixture("NILIX_SYZ_V2_BAD\n", &binding, false).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn shutdown_panic_and_nonzero_status_override_provisional_pass() {
        let binding = binding();
        for (trap, expected) in [
            ("printf 'KERNEL PANIC\\n' >> \"$1\"; exit 0", "kernel_panic"),
            ("exit 7", "qemu_exit_after_begin:"),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let serial = directory.path().join("serial.log");
            std::fs::write(&serial, markers_with_ci_exit(&binding)).unwrap();
            // Pass the trap body separately so nested quotes remain shell data.
            let mut child = Command::new("sh")
                .args([
                    "-c",
                    "trap \"$2\" TERM; printf 'READY\\n' >> \"$1\"; while :; do sleep 0.01; done",
                    "fixture",
                ])
                .arg(&serial)
                .arg(trap)
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while !std::fs::read_to_string(&serial).unwrap().contains("READY") {
                if Instant::now() >= deadline {
                    let _ = terminate_qemu(&mut child, None);
                    panic!("fixture failed to install TERM trap");
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            let result =
                observe_execution(&mut child, &serial, &binding, Duration::from_secs(1)).unwrap();
            assert!(child.try_wait().unwrap().is_some());
            assert!(
                matches!(result, Observation::Crash(reason) if reason.starts_with(expected)),
                "shutdown failure was accepted"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn begin_during_shutdown_cannot_turn_a_guest_hang_into_a_boot_timeout() {
        let binding = binding();
        let directory = tempfile::tempdir().unwrap();
        let serial = directory.path().join("serial.log");
        std::fs::write(&serial, "").unwrap();
        let mut child = Command::new("sh")
            .args([
                "-c",
                "trap 'printf \"%s\" \"$2\" >> \"$1\"; exit 0' TERM; printf 'READY\\n' >> \"$1\"; while :; do sleep 0.01; done",
                "fixture",
            ])
            .arg(&serial)
            .arg(markers(&binding, false))
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !std::fs::read_to_string(&serial).unwrap().contains("READY") {
            if Instant::now() >= deadline {
                let _ = terminate_qemu(&mut child, None);
                panic!("fixture failed to install TERM trap");
            }
            std::thread::sleep(POLL_INTERVAL);
        }
        let result =
            observe_execution(&mut child, &serial, &binding, Duration::from_millis(100)).unwrap();
        assert!(child.try_wait().unwrap().is_some());
        assert!(matches!(result, Observation::Timeout { began: true }));
    }

    #[test]
    #[cfg(unix)]
    fn incomplete_final_protocol_tail_cannot_satisfy_success() {
        let binding = binding();
        let pass = markers_with_ci_exit(&binding);
        for partial in [
            "NILIX_SYZ_V2_FAIL seq=",
            "NILIX_SYZ_V2_UNKNOWN",
            "NILIX_SYZ_",
            "CI-EXIT pid=1 code=7 stage=teardown-complete",
            "CI-EX",
        ] {
            assert!(observe_fixture(&format!("{pass}{partial}"), &binding, false).is_err());
        }
        assert!(matches!(
            observe_fixture(&format!("{pass}ordinary diagnostic tail"), &binding, false).unwrap(),
            Observation::Pass(_)
        ));
    }

    #[test]
    #[cfg(unix)]
    fn serial_offsets_are_exact_and_fatal_evidence_survives_tail_eviction() {
        use std::io::Write;
        let binding = binding();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("serial.log");
        std::fs::write(&path, markers(&binding, false)).unwrap();
        let mut serial = SerialMonitor::open(&path, &binding).unwrap();
        serial.poll().unwrap();
        serial.poll().unwrap();
        assert!(serial.tracker.began);
        let mut writer = OpenOptions::new().append(true).open(&path).unwrap();
        writer.write_all(b"KERNEL PAN").unwrap();
        serial.poll().unwrap();
        writer.write_all(b"IC\n").unwrap();
        writer
            .write_all(&vec![b'x'; MAX_DIAGNOSTIC_LOG + 1])
            .unwrap();
        serial.poll().unwrap();
        assert_eq!(serial.offset, writer.metadata().unwrap().len());
        assert_eq!(serial.recent.len(), MAX_DIAGNOSTIC_LOG);
        assert_eq!(
            serial.crash_classification().as_deref(),
            Some("kernel_panic")
        );
        serial.poll().unwrap();
        assert_eq!(
            serial.crash_classification().as_deref(),
            Some("kernel_panic")
        );
    }

    #[test]
    fn qemu_arguments_attach_fresh_ext3_and_disable_networking() {
        let args = qemu_args(
            Path::new("/usr/share/OVMF/OVMF.fd"),
            Path::new("/tmp/esp"),
            Path::new("/tmp/run/disk.img"),
            Path::new("/tmp/run/serial.log"),
            X86_64_V3_QEMU_CPU,
        )
        .unwrap();
        assert!(args
            .iter()
            .any(|arg| arg.contains("id=syzdisk,cache=writeback")));
        assert!(args.windows(2).any(|pair| pair == ["-nic", "none"]));
        assert!(args
            .windows(2)
            .any(|pair| pair == ["-cpu", X86_64_V3_QEMU_CPU]));
        assert!(args.iter().any(|arg| arg == "virtio-blk-pci,drive=syzdisk"));
        assert!(!args.iter().any(|arg| arg.contains("virtio-serial")));
        assert!(args
            .iter()
            .any(|arg| arg == "format=raw,file=fat:/tmp/esp,snapshot=on"));
        assert!(!args.iter().any(|arg| arg == "-snapshot"));
        assert!(!args
            .iter()
            .any(|arg| arg.contains("id=syzdisk") && arg.contains("snapshot")));
    }

    #[test]
    fn qemu_cpu_profiles_default_to_v3_and_support_baseline() {
        assert!(X86_64_V3_QEMU_CPU.starts_with(BASELINE_QEMU_CPU));
        assert!(X86_64_V3_QEMU_CPU.ends_with(",enforce"));
        for feature in [
            "+xsave",
            "+xsaveopt",
            "+avx",
            "+avx2",
            "+bmi1",
            "+bmi2",
            "+fma",
            "+movbe",
        ] {
            assert!(
                X86_64_V3_QEMU_CPU.contains(feature),
                "missing x86-64-v3 feature {feature}"
            );
        }

        let directory = tempfile::tempdir().unwrap();
        let kernel = directory.path().join("kernel.elf");
        let firmware = directory.path().join("OVMF.fd");
        std::fs::write(&kernel, b"kernel").unwrap();
        std::fs::write(&firmware, b"ovmf").unwrap();

        let default_exec = QemuExecutor::new(
            Path::new("qemu-system-x86_64"),
            &kernel,
            Some(&firmware),
            1,
            16,
            Ext3Tools::default(),
        )
        .unwrap();
        assert_eq!(default_exec.cpu_model(), X86_64_V3_QEMU_CPU);

        let baseline_exec = default_exec.clone().with_cpu_profile("baseline").unwrap();
        assert_eq!(baseline_exec.cpu_model(), BASELINE_QEMU_CPU);

        let v3_exec = baseline_exec.with_cpu_profile("x86-64-v3").unwrap();
        assert_eq!(v3_exec.cpu_model(), X86_64_V3_QEMU_CPU);

        assert!(default_exec.clone().with_cpu_profile("unknown").is_err());
        assert!(default_exec.clone().with_cpu_model("").is_err());
        assert!(default_exec.with_cpu_model("qemu64 +avx").is_err());
    }

    #[test]
    fn bounded_diagnostic_reader_only_retains_the_tail() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("stderr.log");
        std::fs::write(&path, b"0123456789abcdef").unwrap();
        assert_eq!(read_bounded_text(&path, 5), "bcdef");
        assert_eq!(read_bounded_text(&path, 0), "");
    }

    #[test]
    #[cfg(unix)]
    fn pass_waits_for_delayed_ci_exit_before_terminating_child() {
        let binding = binding();
        let directory = tempfile::tempdir().unwrap();
        let serial = directory.path().join("serial.log");
        let witness = directory.path().join("shutdown-synced");
        std::fs::write(&serial, markers(&binding, true)).unwrap();

        // Simulate PID 1 taking 300ms (4x the old 75ms PASS_SETTLE_TIME) to
        // complete shutdown_sync() and emit CI-EXIT after PASS.
        let mut child = Command::new("sh")
            .args([
                "-c",
                "sleep 0.3; printf 'synced\\n' > \"$2\"; printf 'CI-EXIT pid=1 code=0 stage=teardown-complete\\n' >> \"$1\"; while :; do sleep 0.02; done",
                "fixture",
            ])
            .arg(&serial)
            .arg(&witness)
            .spawn()
            .unwrap();

        let started = Instant::now();
        let result =
            observe_execution(&mut child, &serial, &binding, Duration::from_secs(3)).unwrap();
        let elapsed = started.elapsed();

        assert!(child.try_wait().unwrap().is_some());
        assert!(
            matches!(result, Observation::Pass(_)),
            "expected Pass after delayed CI-EXIT, got {result:?}"
        );
        assert!(
            witness.is_file(),
            "QEMU child was terminated before PID 1 finished shutdown_sync and emitted CI-EXIT"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "monitor waited unnecessarily long after CI-EXIT arrived ({elapsed:?})"
        );
    }

    #[test]
    #[cfg(unix)]
    fn nonzero_ci_exit_after_pass_overrides_success() {
        let binding = binding();
        let log = format!(
            "{}CI-EXIT pid=1 code=1 stage=teardown-complete\n",
            markers(&binding, true)
        );
        let result = observe_fixture(&log, &binding, false).unwrap();
        assert!(
            matches!(result, Observation::Crash(ref reason) if reason == "unexpected_ci_exit_code:1"),
            "nonzero CI-EXIT code must override PASS, got {result:?}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn panic_while_waiting_for_ci_exit_overrides_pass() {
        let binding = binding();
        let directory = tempfile::tempdir().unwrap();
        let serial = directory.path().join("serial.log");
        std::fs::write(&serial, markers(&binding, true)).unwrap();

        let mut child = Command::new("sh")
            .args([
                "-c",
                "sleep 0.2; printf 'KERNEL PANIC\\n' >> \"$1\"; while :; do sleep 0.02; done",
                "fixture",
            ])
            .arg(&serial)
            .spawn()
            .unwrap();

        let result =
            observe_execution(&mut child, &serial, &binding, Duration::from_secs(3)).unwrap();
        assert!(child.try_wait().unwrap().is_some());
        assert!(
            matches!(result, Observation::Crash(ref reason) if reason == "kernel_panic"),
            "panic during CI-EXIT wait must override PASS, got {result:?}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn duplicate_ci_exit_or_pass_after_ci_exit_is_protocol_error() {
        let binding = binding();
        let dup = format!(
            "{}CI-EXIT pid=1 code=0 stage=teardown-complete\nCI-EXIT pid=1 code=0 stage=teardown-complete\n",
            markers(&binding, true)
        );
        assert!(observe_fixture(&dup, &binding, false).is_err());

        let malformed = format!("{}CI-EXIT pid=1 bad\n", markers(&binding, true));
        assert!(observe_fixture(&malformed, &binding, false).is_err());

        let out_of_order = format!(
            "{}CI-EXIT pid=1 code=0 stage=teardown-complete\nNILIX_SYZ_V2_PASS seq={} run={} program={} slots=1 tag={}\n",
            markers(&binding, false),
            binding.sequence_hex(),
            binding.run_hex(),
            binding.program_hex(),
            "11".repeat(32)
        );
        assert!(observe_fixture(&out_of_order, &binding, false).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn missing_ci_exit_after_pass_reports_incomplete_teardown() {
        let binding = binding();
        let pass_only = markers(&binding, true);
        let result = observe_fixture(&pass_only, &binding, false).unwrap();
        assert!(
            matches!(result, Observation::Crash(ref reason) if reason == "incomplete_pid1_teardown"),
            "hung PID 1 teardown without CI-EXIT must not pass, got {result:?}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn large_program_timeout_does_not_overflow_pass_exit_deadline() {
        let binding = binding();
        let directory = tempfile::tempdir().unwrap();
        let serial = directory.path().join("serial.log");
        std::fs::write(&serial, markers_with_ci_exit(&binding)).unwrap();
        let mut child = Command::new("sh")
            .args(["-c", "exec sleep 10"])
            .spawn()
            .unwrap();
        let result =
            observe_execution(&mut child, &serial, &binding, Duration::from_secs(u64::MAX))
                .unwrap();
        assert!(child.try_wait().unwrap().is_some());
        assert!(matches!(result, Observation::Pass(_)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn detailed_execution_separates_infra_failures_from_post_begin_crashes_and_caps_deadline() {
        use crate::protocol::{decode_program, encode_result_for_test, KCOV_BITMAP_SIZE};
        use std::os::unix::fs::PermissionsExt;

        let tools_ok = ["mke2fs", "debugfs", "e2fsck"].into_iter().all(|tool| {
            Command::new(tool)
                .arg("-V")
                .output()
                .map(|o| o.status.success() || !o.stderr.is_empty())
                .unwrap_or(false)
        });
        if !tools_ok {
            return;
        }

        let temp = tempfile::Builder::new()
            .prefix("nilix-syz-exec-cat-")
            .tempdir_in("/tmp")
            .unwrap();
        let esp = temp.path().join("esp-syz");
        std::fs::create_dir_all(esp.join("EFI/BOOT")).unwrap();
        let kernel = esp.join("kernel.elf");
        std::fs::write(&kernel, b"kernel").unwrap();
        std::fs::write(esp.join("EFI/BOOT/BOOTX64.EFI"), b"bootloader").unwrap();
        let ovmf = temp.path().join("OVMF.fd");
        std::fs::write(&ovmf, b"ovmf").unwrap();

        let program = SyscallProgram {
            syscalls: vec![Syscall {
                number: SYS_GETPID,
                args: vec![],
            }],
        };

        // Helper that writes a mock QEMU script dumping `/test/syz-program.bin` via debugfs
        // so it can emit authenticated BEGIN/PASS/FAIL markers for the exact run identity!
        let make_executor = |name: &str, script_body: &str, timeout_secs: u64| -> QemuExecutor {
            let script = temp.path().join(name);
            std::fs::write(&script, script_body).unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
            QemuExecutor::new(
                &script,
                &kernel,
                Some(&ovmf),
                timeout_secs,
                16,
                Ext3Tools::default(),
            )
            .unwrap()
        };

        // Common shell preamble to extract disk path and serial path from QEMU argv
        // and read the host-staged `syz-program.host.bin` next to `syz-disk.img`.
        let preamble = r#"#!/bin/sh
set -eu
disk=""
serial=""
while [ $# -gt 0 ]; do
    case "$1" in
        if=none,file=*,format=raw,id=syzdisk*)
            disk="${1#if=none,file=}"
            disk="${disk%%,*}"
            ;;
        file:*)
            serial="${1#file:}"
            ;;
    esac
    shift
done
work_dir="$(dirname "$disk")"
prog="$work_dir/syz-program.host.bin"
seq_hex="$(od -An -tx1 -j32 -N8 "$prog" | tr -d ' \n' | awk '{for(i=15;i>=1;i-=2) printf "%s", substr($0,i,2)}')"
run_hex="$(od -An -tx1 -j40 -N16 "$prog" | tr -d ' \n')"
prog_hex="$(od -An -tx1 -j88 -N32 "$prog" | tr -d ' \n')"
"#;

        // 1. Missing result file after valid BEGIN + PASS + CI-EXIT -> ResultExtraction (NOT GuestCrash).
        let missing_result_exec = make_executor(
            "qemu-missing-result.sh",
            &format!(
                "{preamble}\n\
                 printf 'NILIX_SYZ_V2_BEGIN seq=%s run=%s program=%s\\n' \"$seq_hex\" \"$run_hex\" \"$prog_hex\" >> \"$serial\"\n\
                 printf 'NILIX_SYZ_V2_PASS seq=%s run=%s program=%s slots=0 tag=%s\\n' \"$seq_hex\" \"$run_hex\" \"$prog_hex\" \"{}\" >> \"$serial\"\n\
                 printf 'CI-EXIT pid=1 code=0 stage=teardown-complete\\n' >> \"$serial\"\n",
                "11".repeat(32)
            ),
            5,
        );
        let res1 = missing_result_exec.execute_detailed(&program).unwrap();
        assert!(
            matches!(
                res1,
                DetailedExecutionResult::InfrastructureFailure(InfrastructureFailure {
                    kind: InfrastructureFailureKind::ResultExtraction { .. },
                    ..
                })
            ),
            "missing result must be ResultExtraction, got {res1:?}"
        );

        // 2. Corrupt result file after valid BEGIN + PASS + CI-EXIT -> ResultDecode (NOT GuestCrash).
        let corrupt_result_exec = make_executor(
            "qemu-corrupt-result.sh",
            &format!(
                "{preamble}\n\
                 printf 'corrupt-bytes' > \"$work_dir/bad.bin\"\n\
                 debugfs -w -R \"write $work_dir/bad.bin /test/syz-result.bin\" \"$disk\" >/dev/null 2>&1\n\
                 printf 'NILIX_SYZ_V2_BEGIN seq=%s run=%s program=%s\\n' \"$seq_hex\" \"$run_hex\" \"$prog_hex\" >> \"$serial\"\n\
                 printf 'NILIX_SYZ_V2_PASS seq=%s run=%s program=%s slots=0 tag=%s\\n' \"$seq_hex\" \"$run_hex\" \"$prog_hex\" \"{}\" >> \"$serial\"\n\
                 printf 'CI-EXIT pid=1 code=0 stage=teardown-complete\\n' >> \"$serial\"\n",
                "22".repeat(32)
            ),
            5,
        );
        let res2 = corrupt_result_exec.execute_detailed(&program).unwrap();
        assert!(
            matches!(
                res2,
                DetailedExecutionResult::InfrastructureFailure(InfrastructureFailure {
                    kind: InfrastructureFailureKind::ResultDecode { .. },
                    ..
                })
            ),
            "corrupt result must be ResultDecode, got {res2:?}"
        );

        // 3. Guest FAIL protocol rejection -> GuestProtocolFail (NOT GuestCrash).
        let guest_fail_exec = make_executor(
            "qemu-guest-fail.sh",
            &format!(
                "{preamble}\n\
                 printf 'NILIX_SYZ_V2_BEGIN seq=%s run=%s program=%s\\n' \"$seq_hex\" \"$run_hex\" \"$prog_hex\" >> \"$serial\"\n\
                 printf 'NILIX_SYZ_V2_FAIL seq=%s run=%s program=%s stage=kcov_init code=-16\\n' \"$seq_hex\" \"$run_hex\" \"$prog_hex\" >> \"$serial\"\n"
            ),
            5,
        );
        let res3 = guest_fail_exec.execute_detailed(&program).unwrap();
        assert!(
            matches!(
                res3,
                DetailedExecutionResult::InfrastructureFailure(InfrastructureFailure {
                    kind: InfrastructureFailureKind::GuestProtocolFail {
                        began: true,
                        ref stage,
                        code: -16,
                    },
                    ..
                }) if stage == "kcov_init"
            ),
            "NILIX_SYZ_V2_FAIL must be GuestProtocolFail, got {res3:?}"
        );

        // 4. Serial/result mismatch: write a genuinely valid HMAC-authenticated result file,
        // but emit a different tag in NILIX_SYZ_V2_PASS -> SerialResultMismatch (NOT GuestCrash).
        if Command::new("python3").arg("--version").output().is_ok() {
            let mismatch_exec = make_executor(
                "qemu-serial-mismatch.sh",
                &format!(
                    "{preamble}\n\
                     python3 - \"$prog\" \"$work_dir/valid-res.bin\" <<'PY'\n\
import hashlib, hmac, struct, sys\n\
prog = open(sys.argv[1], 'rb').read()\n\
seq = struct.unpack_from('<Q', prog, 32)[0]\n\
run_id = prog[40:56]\n\
auth_key = prog[56:88]\n\
digest = prog[88:120]\n\
total = 128 + 8 + 4096 + 32\n\
buf = bytearray(total)\n\
buf[:8] = b'NLSYZRS\\x00'\n\
struct.pack_into('<HH11IQ', buf, 8, 2, 128, total, 0, 0, 1, 1, 4096, 0, 128, 136, 4232, 0, seq)\n\
buf[64:80] = run_id\n\
buf[80:112] = digest\n\
struct.pack_into('<q', buf, 128, 1)\n\
tag = hmac.new(auth_key, b'NILIX-SYZ-RESULT-V2' + bytes(buf[:4232]), hashlib.sha256).digest()\n\
buf[4232:] = tag\n\
open(sys.argv[2], 'wb').write(buf)\n\
PY\n\
                     debugfs -w -R \"write $work_dir/valid-res.bin /test/syz-result.bin\" \"$disk\" >/dev/null 2>&1\n\
                     printf 'NILIX_SYZ_V2_BEGIN seq=%s run=%s program=%s\\n' \"$seq_hex\" \"$run_hex\" \"$prog_hex\" >> \"$serial\"\n\
                     printf 'NILIX_SYZ_V2_PASS seq=%s run=%s program=%s slots=0 tag=%s\\n' \"$seq_hex\" \"$run_hex\" \"$prog_hex\" \"{}\" >> \"$serial\"\n\
                     printf 'CI-EXIT pid=1 code=0 stage=teardown-complete\\n' >> \"$serial\"\n",
                    "ff".repeat(32)
                ),
                5,
            );
            let res4 = mismatch_exec.execute_detailed(&program).unwrap();
            assert!(
                matches!(
                    res4,
                    DetailedExecutionResult::InfrastructureFailure(InfrastructureFailure {
                        kind: InfrastructureFailureKind::SerialResultMismatch,
                        ..
                    })
                ),
                "mismatched PASS tag against valid binary result must be SerialResultMismatch, got {res4:?}"
            );
        }
        {
            let encoded = encode_program(&program, &ExecutionIdentity::random(99)).unwrap();
            let decoded_prog = decode_program(&encoded.bytes).unwrap();
            let valid_result =
                encode_result_for_test(&decoded_prog.binding, &[42], &vec![0u8; KCOV_BITMAP_SIZE])
                    .unwrap();
            let decoded_res = decode_result(&valid_result, &encoded.binding).unwrap();
            assert_eq!(decoded_res.returns, vec![42]);
        }

        // 5. Confirmed post-BEGIN KERNEL PANIC -> GuestCrash!
        let crash_exec = make_executor(
            "qemu-post-begin-crash.sh",
            &format!(
                "{preamble}\n\
                 printf 'NILIX_SYZ_V2_BEGIN seq=%s run=%s program=%s\\nKERNEL PANIC\\n' \"$seq_hex\" \"$run_hex\" \"$prog_hex\" >> \"$serial\"\n"
            ),
            5,
        );
        let res5 = crash_exec.execute_detailed(&program).unwrap();
        assert!(
            matches!(
                res5,
                DetailedExecutionResult::GuestCrash(ref info) if info.classification == "kernel_panic"
            ),
            "post-BEGIN panic must remain GuestCrash, got {res5:?}"
        );

        // 6. Campaign deadline caps execution across disk prep + QEMU boot/shutdown.
        let slow_exec = make_executor("qemu-slow.sh", "#!/bin/sh\nexec sleep 30\n", 30);
        let start = Instant::now();
        let capped = slow_exec
            .execute_with_deadline(&program, Some(start + Duration::from_millis(120)))
            .unwrap();
        assert!(
            matches!(capped, DetailedExecutionResult::Timeout),
            "expected capped Timeout, got {capped:?}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "campaign deadline did not cap per-program timeout ({:?})",
            start.elapsed()
        );
    }
}
