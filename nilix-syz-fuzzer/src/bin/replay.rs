//! Single-program replay harness for the syzkaller-style fuzzer.
//!
//! Loads a serialized `SyscallProgram` (`crash-*.bin` / `prog-*.bin` JSON
//! files written by `nilix-syz-fuzzer`), re-executes it against the V2
//! syz-executor KCOV kernel through `QemuExecutor`, and prints structured
//! classifications separating confirmed post-`BEGIN` guest crashes from
//! infrastructure, extraction, decoding, and guest setup/FAIL rejections.

use std::path::PathBuf;
use std::process::ExitCode;

use nilix_syz_fuzzer::disk::Ext3Tools;
use nilix_syz_fuzzer::executor::{DetailedExecutionResult, QemuExecutor};
use nilix_syz_fuzzer::program::SyscallProgram;

pub const DEFAULT_REPLAY_KERNEL_PATH: &str = "esp-syz/kernel.elf";

fn parse_args() -> Result<Args, String> {
    parse_args_from(std::env::args().skip(1))
}

fn parse_args_from<I>(mut args: I) -> Result<Args, String>
where
    I: Iterator<Item = String>,
{
    let program_path = match args.next() {
        Some(p) => PathBuf::from(p),
        None => {
            return Err("usage: replay <program.bin> [--kernel PATH] [--ovmf PATH] \
                 [--qemu PATH] [--timeout SECS] [--repeat N]"
                .to_string());
        }
    };
    let mut a = Args {
        program_path,
        kernel: PathBuf::from(DEFAULT_REPLAY_KERNEL_PATH),
        ovmf: None,
        qemu: PathBuf::from("qemu-system-x86_64"),
        timeout: 30,
        repeat: 1,
    };
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--kernel" => a.kernel = PathBuf::from(args.next().ok_or("--kernel needs a value")?),
            "--ovmf" => a.ovmf = Some(PathBuf::from(args.next().ok_or("--ovmf needs a value")?)),
            "--qemu" => a.qemu = PathBuf::from(args.next().ok_or("--qemu needs a value")?),
            "--timeout" => {
                a.timeout = args
                    .next()
                    .ok_or("--timeout needs a value")?
                    .parse()
                    .map_err(|_| "invalid --timeout")?;
            }
            "--repeat" => {
                a.repeat = args
                    .next()
                    .ok_or("--repeat needs a value")?
                    .parse()
                    .map_err(|_| "invalid --repeat")?;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
    }
    validate_args(&a)?;
    Ok(a)
}

fn validate_args(args: &Args) -> Result<(), String> {
    if args.repeat == 0 {
        return Err("--repeat must be a positive integer (>= 1)".to_string());
    }
    if args.timeout == 0 {
        return Err("--timeout must be a positive integer (>= 1)".to_string());
    }
    Ok(())
}

#[derive(Debug)]
struct Args {
    program_path: PathBuf,
    kernel: PathBuf,
    ovmf: Option<PathBuf>,
    qemu: PathBuf,
    timeout: u64,
    repeat: usize,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ReplaySummary {
    completed_executions: usize,
    successes: usize,
    crashes: usize,
    boot_failures: usize,
    infrastructure_failures: usize,
    timeouts: usize,
    hangs: usize,
    errors: usize,
}

impl ReplaySummary {
    fn exit_code(&self) -> ExitCode {
        if self.completed_executions == 0 {
            return ExitCode::from(1);
        }
        if self.crashes
            + self.boot_failures
            + self.infrastructure_failures
            + self.timeouts
            + self.hangs
            + self.errors
            > 0
        {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        }
    }
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };

    let program = match SyscallProgram::load_from_file(&args.program_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!(
                "failed to load program {}: {e:#}",
                args.program_path.display()
            );
            return ExitCode::from(1);
        }
    };

    // Validate executor setup upfront before executing runs.
    if let Err(e) = build_executor(&args) {
        eprintln!("executor setup failed: {e:#}");
        return ExitCode::from(1);
    }

    println!(
        "Program: {}",
        program.to_json().unwrap_or_else(|_| "<unprintable>".into())
    );
    println!("Kernel:  {}", args.kernel.display());
    println!(
        "Repeat:  {}, per-run timeout: {}s\n",
        args.repeat, args.timeout
    );

    let summary = run_replay_loop(&args, &program, || {
        let executor = build_executor(&args)?;
        executor.execute_detailed(&program)
    });

    println!(
        "\nSummary over {} runs (completed={}): success={} crash={} boot_failure={} infra_failure={} timeout={} hang={} error={}",
        args.repeat,
        summary.completed_executions,
        summary.successes,
        summary.crashes,
        summary.boot_failures,
        summary.infrastructure_failures,
        summary.timeouts,
        summary.hangs,
        summary.errors
    );
    if summary.completed_executions == 0 {
        eprintln!(
            "replay inconclusive: 0 executions completed across {} requested run(s)",
            args.repeat
        );
    }
    summary.exit_code()
}

fn run_replay_loop<F>(args: &Args, _program: &SyscallProgram, mut run_once: F) -> ReplaySummary
where
    F: FnMut() -> anyhow::Result<DetailedExecutionResult>,
{
    let mut summary = ReplaySummary::default();

    for i in 1..=args.repeat {
        match run_once() {
            Ok(DetailedExecutionResult::Success(cov)) => {
                summary.completed_executions += 1;
                summary.successes += 1;
                println!(
                    "[{i}/{}] SUCCESS (coverage {} bytes)",
                    args.repeat,
                    cov.len()
                );
            }
            Ok(DetailedExecutionResult::GuestCrash(info)) => {
                summary.completed_executions += 1;
                summary.crashes += 1;
                println!(
                    "[{i}/{}] CRASH classification={}",
                    args.repeat, info.classification
                );
                println!("----- serial log -----");
                println!("{}", info.serial_log);
                println!("----- qemu stderr -----");
                println!("{}", info.qemu_stderr);
                println!("----------------------");
            }
            Ok(DetailedExecutionResult::InfrastructureFailure(failure)) => {
                summary.infrastructure_failures += 1;
                println!(
                    "[{i}/{}] INFRASTRUCTURE FAILURE category={} classification={}",
                    args.repeat,
                    failure.kind.category(),
                    failure.classification()
                );
                println!("----- serial log -----\n{}", failure.serial_log);
                println!("----- qemu stderr -----\n{}", failure.qemu_stderr);
            }
            Ok(DetailedExecutionResult::BootFailure(info)) => {
                summary.boot_failures += 1;
                println!(
                    "[{i}/{}] BOOT FAILURE classification={}",
                    args.repeat, info.classification
                );
                println!("----- serial log -----\n{}", info.serial_log);
                println!("----- qemu stderr -----\n{}", info.qemu_stderr);
            }
            Ok(DetailedExecutionResult::Timeout) => {
                summary.timeouts += 1;
                println!("[{i}/{}] TIMEOUT (no BEGIN marker observed)", args.repeat);
            }
            Ok(DetailedExecutionResult::Hang) => {
                summary.hangs += 1;
                println!(
                    "[{i}/{}] HANG (began but never reached PASS/FAIL)",
                    args.repeat
                );
            }
            Err(e) => {
                summary.errors += 1;
                println!("[{i}/{}] EXECUTOR ERROR: {e:#}", args.repeat);
            }
        }
    }

    summary
}

fn build_executor(args: &Args) -> anyhow::Result<QemuExecutor> {
    QemuExecutor::new(
        &args.qemu,
        &args.kernel,
        args.ovmf.as_deref(),
        args.timeout,
        128,
        Ext3Tools::default(),
    )?
    .with_cpu_profile_from_env()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nilix_syz_fuzzer::executor::{
        InfrastructureFailure, InfrastructureFailureKind, BASELINE_QEMU_CPU, X86_64_V3_QEMU_CPU,
    };
    use nilix_syz_fuzzer::program::{Syscall, SYS_GETPID};

    fn sample_program() -> SyscallProgram {
        SyscallProgram {
            syscalls: vec![Syscall {
                number: SYS_GETPID,
                args: vec![],
            }],
        }
    }

    #[test]
    fn replay_defaults_to_esp_syz_and_rejects_nonpositive_repeat_or_timeout() {
        let parsed = parse_args_from(["prog.bin".to_string()].into_iter()).unwrap();
        assert_eq!(parsed.kernel, PathBuf::from("esp-syz/kernel.elf"));
        assert_eq!(parsed.repeat, 1);
        assert_eq!(parsed.timeout, 30);

        let zero_repeat = parse_args_from(
            ["prog.bin", "--repeat", "0"]
                .into_iter()
                .map(str::to_string),
        );
        assert!(zero_repeat.is_err());

        let zero_timeout = parse_args_from(
            ["prog.bin", "--timeout", "0"]
                .into_iter()
                .map(str::to_string),
        );
        assert!(zero_timeout.is_err());
    }

    #[test]
    fn replay_summary_marks_zero_completed_or_infra_failures_as_nonzero() {
        let args = Args {
            program_path: PathBuf::from("prog.bin"),
            kernel: PathBuf::from("esp-syz/kernel.elf"),
            ovmf: None,
            qemu: PathBuf::from("qemu-system-x86_64"),
            timeout: 5,
            repeat: 2,
        };
        let prog = sample_program();

        let timeout_summary =
            run_replay_loop(&args, &prog, || Ok(DetailedExecutionResult::Timeout));
        assert_eq!(timeout_summary.completed_executions, 0);
        assert_eq!(timeout_summary.timeouts, 2);
        assert_eq!(timeout_summary.exit_code(), ExitCode::from(1));

        let infra_summary = run_replay_loop(&args, &prog, || {
            Ok(DetailedExecutionResult::InfrastructureFailure(
                InfrastructureFailure {
                    kind: InfrastructureFailureKind::GuestProtocolFail {
                        began: false,
                        stage: "read_input".to_string(),
                        code: -5,
                    },
                    serial_log: String::new(),
                    qemu_stderr: String::new(),
                },
            ))
        });
        assert_eq!(infra_summary.completed_executions, 0);
        assert_eq!(infra_summary.crashes, 0);
        assert_eq!(infra_summary.infrastructure_failures, 2);
        assert_eq!(infra_summary.exit_code(), ExitCode::from(1));
    }

    #[test]
    fn replay_honors_qemu_cpu_profile_env() {
        let directory = tempfile::tempdir().unwrap();
        let kernel = directory.path().join("kernel.elf");
        let firmware = directory.path().join("OVMF.fd");
        std::fs::write(&kernel, b"kernel").unwrap();
        std::fs::write(&firmware, b"ovmf").unwrap();

        let args = Args {
            program_path: directory.path().join("program.json"),
            kernel,
            ovmf: Some(firmware),
            qemu: PathBuf::from("qemu-system-x86_64"),
            timeout: 5,
            repeat: 1,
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
