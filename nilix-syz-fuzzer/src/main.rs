use anyhow::{bail, Context, Result};
use clap::Parser;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use nilix_syz_fuzzer::corpus::Corpus;
use nilix_syz_fuzzer::coverage::CoverageTracker;
use nilix_syz_fuzzer::disk::Ext3Tools;
use nilix_syz_fuzzer::executor::{DetailedExecutionResult, QemuExecutor};
use nilix_syz_fuzzer::mutator::SyscallMutator;
use nilix_syz_fuzzer::program::SyscallProgram;
use nilix_syz_fuzzer::stats::FuzzStats;

pub const DEFAULT_SYZ_KERNEL_PATH: &str = "esp-syz/kernel.elf";
const MAX_CONSECUTIVE_ERRORS: u32 = 64;

#[derive(Parser, Debug)]
#[command(name = "nilix-syz-fuzzer")]
#[command(about = "Syzkaller-style coverage-guided fuzzer for Nilix kernel")]
struct Args {
    /// Path to corpus directory
    #[arg(long, default_value = "syz-corpus")]
    corpus_dir: PathBuf,

    /// Path to crash directory
    #[arg(long, default_value = "syz-crashes")]
    crash_dir: PathBuf,

    /// Path to V2 syz-executor KCOV-enabled kernel
    #[arg(long, default_value = DEFAULT_SYZ_KERNEL_PATH)]
    kernel: PathBuf,

    /// Total fuzzing campaign duration in seconds (must be > 0)
    #[arg(long, default_value = "3600")]
    timeout: u64,

    /// Number of parallel workers (must be > 0)
    #[arg(long, default_value = "4")]
    workers: usize,

    /// QEMU binary path
    #[arg(long, default_value = "qemu-system-x86_64")]
    qemu: PathBuf,

    /// OVMF firmware path
    #[arg(long)]
    ovmf: Option<PathBuf>,

    /// Per-program timeout in seconds (must be > 0)
    #[arg(long, default_value = "30")]
    program_timeout: u64,
}

fn validate_campaign_args(args: &Args) -> Result<()> {
    if args.timeout == 0 {
        bail!("campaign --timeout must be positive (got 0)");
    }
    if args.program_timeout == 0 {
        bail!("per-program --program-timeout must be positive (got 0)");
    }
    if args.workers == 0 {
        bail!("--workers must be positive (got 0)");
    }
    if !args.kernel.is_file() {
        bail!("Kernel not found: {}", args.kernel.display());
    }
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();
    run_campaign(&args).map(|_| ())
}

fn run_campaign(args: &Args) -> Result<FuzzStats> {
    // Validate positive timeouts, worker counts, and executor inputs BEFORE
    // creating any corpus or crash output directories on disk.
    validate_campaign_args(args)?;
    let executor = build_executor(args)?;

    run_campaign_with_runner(args, |program, campaign_deadline| {
        executor.execute_with_deadline(program, Some(campaign_deadline))
    })
}

fn run_campaign_with_runner<F>(args: &Args, mut runner: F) -> Result<FuzzStats>
where
    F: FnMut(&SyscallProgram, Instant) -> Result<DetailedExecutionResult>,
{
    validate_campaign_args(args)?;

    std::fs::create_dir_all(&args.corpus_dir).context("Failed to create corpus directory")?;
    std::fs::create_dir_all(&args.crash_dir).context("Failed to create crash directory")?;

    println!("=== Nilix Syzkaller-Style Fuzzer ===");
    println!("Kernel:          {}", args.kernel.display());
    println!("Corpus:          {}", args.corpus_dir.display());
    println!("Crashes:         {}", args.crash_dir.display());
    println!("Workers:         {}", args.workers);
    println!("Timeout:         {}s", args.timeout);
    println!("Program timeout: {}s", args.program_timeout);
    println!();

    let mut corpus = Corpus::new(&args.corpus_dir)?;
    let mut mutator = SyscallMutator::new();
    let mut coverage = CoverageTracker::new();
    let mut stats = FuzzStats::new();

    if corpus.is_empty() {
        println!("Corpus is empty, generating initial seed...");
        let seed = mutator.generate_seed()?;
        corpus.add(seed, vec![0; 4096])?;
    }

    println!("Starting fuzzing with {} corpus entries...\n", corpus.len());

    let start_time = Instant::now();
    let deadline = start_time
        .checked_add(Duration::from_secs(args.timeout))
        .unwrap_or_else(|| start_time + Duration::from_secs(365 * 24 * 3600));
    let mut consecutive_errors = 0u32;

    while Instant::now() < deadline {
        stats.iterations += 1;

        let seed = match corpus.select_seed(&stats) {
            Ok(seed) => seed,
            Err(error) => {
                stats.errors += 1;
                consecutive_errors = consecutive_errors.saturating_add(1);
                eprintln!("[!] seed selection failed (continuing): {error:#}");
                if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                    bail!("too many consecutive fuzzer errors: {error:#}");
                }
                sleep_until(Duration::from_millis(10), deadline);
                continue;
            }
        };

        let program = match mutator.mutate(&seed) {
            Ok(program) => program,
            Err(error) => {
                stats.errors += 1;
                consecutive_errors = consecutive_errors.saturating_add(1);
                eprintln!("[!] mutation failed (continuing): {error:#}");
                if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                    bail!("too many consecutive fuzzer errors: {error:#}");
                }
                sleep_until(Duration::from_millis(10), deadline);
                continue;
            }
        };

        let execution = match runner(&program, deadline) {
            Ok(execution) => execution,
            Err(error) => {
                stats.errors += 1;
                consecutive_errors = consecutive_errors.saturating_add(1);
                eprintln!("[!] execution failed (continuing): {error:#}");
                if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                    bail!("too many consecutive fuzzer errors: {error:#}");
                }
                sleep_until(Duration::from_millis(10), deadline);
                continue;
            }
        };

        match execution {
            DetailedExecutionResult::Success(cov) => {
                consecutive_errors = 0;
                stats.completed_executions += 1;
                if coverage.is_new(&cov) {
                    if let Err(error) = corpus.add(program, cov.clone()) {
                        stats.errors += 1;
                        eprintln!("[!] failed to persist new corpus entry: {error:#}");
                        continue;
                    }
                    coverage.update(&cov);
                    println!(
                        "[+] New coverage discovered! Total occupied slots: {}",
                        coverage.total_occupied_slots()
                    );
                    stats.new_coverage += 1;
                }
                stats.successes += 1;
            }
            DetailedExecutionResult::GuestCrash(info) => {
                consecutive_errors = 0;
                stats.completed_executions += 1;
                println!("[!] CRASH detected: {}", info.classification);
                match save_crash_program(&args.crash_dir, &program) {
                    Ok(crash_file) => {
                        println!("[!] Crash reproducer saved: {}", crash_file.display());
                        stats.crashes += 1;
                    }
                    Err(error) => {
                        stats.errors += 1;
                        eprintln!("[!] failed to save crash reproducer (continuing): {error:#}");
                    }
                }
            }
            DetailedExecutionResult::InfrastructureFailure(failure) => {
                // M11c-003: never save transport, extraction, result-decode, serial mismatch,
                // or guest FAIL protocol rejections as program crashes, and never reset the
                // consecutive infrastructure error streak.
                stats.errors += 1;
                stats.infrastructure_failures += 1;
                consecutive_errors = consecutive_errors.saturating_add(1);
                eprintln!(
                    "[!] infrastructure/protocol failure [{}]: {}",
                    failure.kind.category(),
                    failure.classification()
                );
                if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                    bail!(
                        "too many consecutive fuzzer infrastructure errors ({}): {}",
                        failure.kind.category(),
                        failure.classification()
                    );
                }
                sleep_until(Duration::from_millis(10), deadline);
            }
            DetailedExecutionResult::BootFailure(info) => {
                bail!("QEMU boot failed before BEGIN: {}", info.classification);
            }
            DetailedExecutionResult::Timeout => {
                stats.timeouts += 1;
            }
            DetailedExecutionResult::Hang => {
                println!("[!] HANG detected");
                stats.hangs += 1;
            }
        }

        if stats.iterations % 100 == 0 {
            stats.print_progress();
        }
    }

    println!("\n=== Fuzzing Complete ===");
    stats.print_final();
    println!("Corpus entries: {}", corpus.len());
    println!("Total occupied slots: {}", coverage.total_occupied_slots());

    if stats.completed_executions == 0 {
        bail!(
            "fuzzing campaign inconclusive: 0 executions completed across {} iteration(s) (timeouts={}, hangs={}, infra_failures={}, errors={})",
            stats.iterations,
            stats.timeouts,
            stats.hangs,
            stats.infrastructure_failures,
            stats.errors
        );
    }

    Ok(stats)
}

fn sleep_until(duration: Duration, deadline: Instant) {
    let remaining = deadline.saturating_duration_since(Instant::now());
    let wait = duration.min(remaining);
    if !wait.is_zero() {
        std::thread::sleep(wait);
    }
}

static NEXT_CRASH_ID: AtomicU64 = AtomicU64::new(1);

/// Persist a confirmed post-`BEGIN` crash reproducer without clobbering existing artifacts.
fn save_crash_program(crash_dir: &std::path::Path, program: &SyscallProgram) -> Result<PathBuf> {
    let data = program.canonical_json()?;
    let timestamp_nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    for _ in 0..1024u16 {
        let sequence = NEXT_CRASH_ID.fetch_add(1, Ordering::Relaxed);
        let path = crash_dir.join(format!("crash-{timestamp_nanos}-{sequence}.bin"));
        let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("failed to create {}", path.display()));
            }
        };
        file.write_all(&data)
            .with_context(|| format!("failed to write {}", path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync {}", path.display()))?;
        return Ok(path);
    }

    bail!("could not allocate a unique crash filename")
}

fn build_executor(args: &Args) -> Result<QemuExecutor> {
    QemuExecutor::new(
        &args.qemu,
        &args.kernel,
        args.ovmf.as_deref(),
        args.program_timeout,
        128,
        Ext3Tools::default(),
    )?
    .with_cpu_profile_from_env()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nilix_syz_fuzzer::executor::{
        CrashInfo, InfrastructureFailure, InfrastructureFailureKind, BASELINE_QEMU_CPU,
        X86_64_V3_QEMU_CPU,
    };

    #[test]
    fn cli_defaults_kernel_to_v2_esp_syz_image() {
        let parsed = Args::try_parse_from(["nilix-syz-fuzzer"]).unwrap();
        assert_eq!(parsed.kernel, PathBuf::from("esp-syz/kernel.elf"));
    }

    #[test]
    fn rejects_zero_campaign_duration_or_workers_before_creating_output_dirs() {
        let directory = tempfile::tempdir().unwrap();
        let kernel = directory.path().join("kernel.elf");
        let firmware = directory.path().join("OVMF.fd");
        std::fs::write(&kernel, b"kernel").unwrap();
        std::fs::write(&firmware, b"ovmf").unwrap();

        for (timeout, program_timeout, workers) in [(0, 5, 1), (10, 0, 1), (10, 5, 0)] {
            let corpus_dir = directory
                .path()
                .join(format!("corpus-{timeout}-{program_timeout}-{workers}"));
            let crash_dir = directory
                .path()
                .join(format!("crashes-{timeout}-{program_timeout}-{workers}"));
            let args = Args {
                corpus_dir: corpus_dir.clone(),
                crash_dir: crash_dir.clone(),
                kernel: kernel.clone(),
                timeout,
                workers,
                qemu: PathBuf::from("qemu-system-x86_64"),
                ovmf: Some(firmware.clone()),
                program_timeout,
            };
            assert!(run_campaign(&args).is_err());
            assert!(
                !corpus_dir.exists() && !crash_dir.exists(),
                "invalid upfront arguments must not create output directories"
            );
        }
    }

    #[test]
    fn zero_completed_executions_returns_inconclusive_error() {
        let directory = tempfile::tempdir().unwrap();
        let kernel = directory.path().join("kernel.elf");
        let firmware = directory.path().join("OVMF.fd");
        std::fs::write(&kernel, b"kernel").unwrap();
        std::fs::write(&firmware, b"ovmf").unwrap();

        let args = Args {
            corpus_dir: directory.path().join("corpus"),
            crash_dir: directory.path().join("crashes"),
            kernel,
            timeout: 1,
            workers: 1,
            qemu: PathBuf::from("qemu-system-x86_64"),
            ovmf: Some(firmware),
            program_timeout: 1,
        };

        let err = match run_campaign_with_runner(&args, |_program, deadline| {
            let rem = deadline.saturating_duration_since(Instant::now());
            if !rem.is_zero() {
                std::thread::sleep(rem);
            }
            Ok(DetailedExecutionResult::Timeout)
        }) {
            Ok(_) => panic!("all-timeout campaign must be inconclusive"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("inconclusive"));
    }

    #[test]
    fn infrastructure_failures_never_save_crash_reproducers_and_trip_error_streak() {
        let directory = tempfile::tempdir().unwrap();
        let kernel = directory.path().join("kernel.elf");
        let firmware = directory.path().join("OVMF.fd");
        std::fs::write(&kernel, b"kernel").unwrap();
        std::fs::write(&firmware, b"ovmf").unwrap();

        let crash_dir = directory.path().join("crashes");
        let args = Args {
            corpus_dir: directory.path().join("corpus"),
            crash_dir: crash_dir.clone(),
            kernel,
            timeout: 30,
            workers: 1,
            qemu: PathBuf::from("qemu-system-x86_64"),
            ovmf: Some(firmware.clone()),
            program_timeout: 5,
        };

        let mut calls = 0u32;
        let err = match run_campaign_with_runner(&args, |_program, _deadline| {
            calls += 1;
            Ok(DetailedExecutionResult::InfrastructureFailure(
                InfrastructureFailure {
                    kind: InfrastructureFailureKind::SerialResultMismatch,
                    serial_log: String::new(),
                    qemu_stderr: String::new(),
                },
            ))
        }) {
            Ok(_) => panic!("sustained infrastructure failure streak must abort"),
            Err(err) => err,
        };
        assert_eq!(calls, MAX_CONSECUTIVE_ERRORS);
        assert!(err
            .to_string()
            .contains("too many consecutive fuzzer infrastructure errors"));
        assert_eq!(
            std::fs::read_dir(&crash_dir).unwrap().count(),
            0,
            "infrastructure failures must never be persisted as crash reproducers"
        );

        // Contrast with a confirmed post-BEGIN guest crash, which IS persisted.
        let crash_dir_ok = directory.path().join("real-crashes");
        let args_crash = Args {
            corpus_dir: directory.path().join("corpus-crash"),
            crash_dir: crash_dir_ok.clone(),
            kernel: directory.path().join("kernel.elf"),
            timeout: 1,
            workers: 1,
            qemu: PathBuf::from("qemu-system-x86_64"),
            ovmf: Some(firmware),
            program_timeout: 5,
        };
        let stats = run_campaign_with_runner(&args_crash, |_program, deadline| {
            let rem = deadline.saturating_duration_since(Instant::now());
            if !rem.is_zero() {
                std::thread::sleep(rem);
            }
            Ok(DetailedExecutionResult::GuestCrash(CrashInfo {
                classification: "kernel_panic".to_string(),
                serial_log: "KERNEL PANIC".to_string(),
                qemu_stderr: String::new(),
            }))
        })
        .unwrap();
        assert_eq!(stats.completed_executions, 1);
        assert_eq!(stats.crashes, 1);
        assert_eq!(std::fs::read_dir(&crash_dir_ok).unwrap().count(), 1);
    }

    #[test]
    fn standalone_fuzzer_honors_qemu_cpu_profile_env() {
        let directory = tempfile::tempdir().unwrap();
        let kernel = directory.path().join("kernel.elf");
        let firmware = directory.path().join("OVMF.fd");
        std::fs::write(&kernel, b"kernel").unwrap();
        std::fs::write(&firmware, b"ovmf").unwrap();

        let args = Args {
            corpus_dir: directory.path().join("corpus"),
            crash_dir: directory.path().join("crashes"),
            kernel,
            timeout: 1,
            workers: 1,
            qemu: PathBuf::from("qemu-system-x86_64"),
            ovmf: Some(firmware),
            program_timeout: 5,
        };

        let previous = std::env::var_os("QEMU_CPU_PROFILE");

        std::env::remove_var("QEMU_CPU_PROFILE");
        assert_eq!(
            build_executor(&args).unwrap().cpu_model(),
            X86_64_V3_QEMU_CPU
        );

        std::env::set_var("QEMU_CPU_PROFILE", "baseline");
        assert_eq!(
            build_executor(&args).unwrap().cpu_model(),
            BASELINE_QEMU_CPU
        );

        std::env::set_var("QEMU_CPU_PROFILE", "x86-64-v3");
        assert_eq!(
            build_executor(&args).unwrap().cpu_model(),
            X86_64_V3_QEMU_CPU
        );

        std::env::set_var("QEMU_CPU_PROFILE", "typo");
        assert!(build_executor(&args).is_err());

        match previous {
            Some(value) => std::env::set_var("QEMU_CPU_PROFILE", value),
            None => std::env::remove_var("QEMU_CPU_PROFILE"),
        }
    }
}
