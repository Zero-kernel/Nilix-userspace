//! Compile and exercise the Phase-7 crash triage compatibility module and
//! enforce the active module/test inventory across `fuzzer/`.

#![allow(dead_code)]

extern crate alloc;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[path = "../mod.rs"]
mod legacy_scaffold;

use legacy_scaffold::crash_triage::{CrashInput, CrashTriageSystem, TriageResult};

#[test]
fn crash_triage_preserves_inputs_without_a_verified_oracle() {
    let mut triage = CrashTriageSystem::new();
    let result = triage.process_crash(CrashInput {
        input: vec![1, 2, 3],
        output: "PANIC: integration".to_string(),
        exit_code: 1,
    });
    match result {
        TriageResult::NewCrash { reproducer, .. } => assert_eq!(reproducer, vec![1, 2, 3]),
        TriageResult::Duplicate { .. } => panic!("first crash was unexpectedly a duplicate"),
    }
}

#[test]
fn historical_module_path_exposes_only_the_repaired_api() {
    let mut triage = legacy_scaffold::crash_triage::CrashTriageSystem::new();
    let result = triage.process_crash(legacy_scaffold::crash_triage::CrashInput {
        input: vec![7],
        output: "PANIC: legacy-path".to_string(),
        exit_code: 1,
    });
    assert!(matches!(
        result,
        legacy_scaffold::crash_triage::TriageResult::NewCrash { .. }
    ));
}

#[test]
fn wired_minimizer_and_stateful_coverage_modules_are_publicly_usable() {
    use fuzzer::minimizer::{FailCondition, Minimizer, ReductionStrategy, Syscall};
    use fuzzer::stateful_coverage::{StateTransition, StatefulCoverage};

    let input = vec![
        Syscall {
            number: 2,
            args: [0; 6],
        },
        Syscall {
            number: 39,
            args: [0; 6],
        },
        Syscall {
            number: 1,
            args: [3, 0, 0, 0, 0, 0],
        },
    ];
    let mut minimizer = Minimizer::new(input, FailCondition::Crash)
        .with_strategy(ReductionStrategy::RemoveSyscalls);
    let reduced = minimizer
        .minimize(|seq| seq.iter().any(|s| s.number == 2) && seq.iter().any(|s| s.number == 1));
    assert_eq!(reduced.len(), 2);

    let mut cov = StatefulCoverage::new();
    cov.record_edge(7);
    cov.record_transition(StateTransition::new(1, 0, 1, 2));
    assert_eq!(cov.edge_count(), 1);
    assert_eq!(cov.state_count(), 1);
}

fn collect_rs_files(root: &Path, dir: &Path, out: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).expect("read fuzzer directory") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .expect("strip root")
            .to_string_lossy()
            .replace('\\', "/");
        if path.is_dir() {
            if rel == "archive" || rel.starts_with("target") || rel.starts_with('.') {
                continue;
            }
            collect_rs_files(root, &path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.insert(rel);
        }
    }
}

#[test]
fn active_fuzzer_module_and_test_inventory_has_zero_disconnected_files() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    let mut active_files = BTreeSet::new();
    collect_rs_files(&manifest_dir, &manifest_dir, &mut active_files);

    let expected_compiled: BTreeSet<String> = [
        "corpus.rs",
        "crash_triage.rs",
        "executor.rs",
        "main.rs",
        "minimizer.rs",
        "mod.rs",
        "mutator.rs",
        "seeds.rs",
        "src/bin/continuous-fuzzer.rs",
        "src/bin/crash-triage.rs",
        "src/lib.rs",
        "stateful_coverage.rs",
        "tests/executor_regression.rs",
        "tests/scaffold_regression.rs",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    assert_eq!(
        active_files, expected_compiled,
        "every active .rs file in fuzzer/ must be wired into a compiled Cargo target"
    );

    // Archived prototypes must not hide unexecuted #[test] functions.
    let archive_dir = manifest_dir.join("archive");
    assert!(archive_dir.join("README.md").is_file());
    for entry in fs::read_dir(&archive_dir).expect("read archive directory") {
        let path = entry.expect("archive entry").path();
        if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let source = fs::read_to_string(&path).expect("read archived file");
            assert!(
                !source.contains("#[test]"),
                "archived prototype {} must not contain disconnected #[test] items",
                path.display()
            );
        }
    }

    // Verify the concrete no_std defects stay fixed in source.
    let main_src = fs::read_to_string(manifest_dir.join("main.rs")).expect("read main.rs");
    assert!(
        !main_src.contains("lateout(\"rax\") ret,\n            options(noreturn)")
            && !main_src.contains("lateout(\"rax\") ret,\r\n            options(noreturn)"),
        "main.rs must not combine lateout with options(noreturn)"
    );
    let corpus_src = fs::read_to_string(manifest_dir.join("corpus.rs")).expect("read corpus.rs");
    assert!(
        !corpus_src.contains(".sqrt()"),
        "corpus.rs must remain no_std-compatible without std float .sqrt()"
    );
}
