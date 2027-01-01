# Archived Phase 5–7 Fuzzer Prototypes

The `.rs` files in this `archive/` directory are early, uncompiled Phase 5–7
design sketches that predated the production `nilix-syz-fuzzer`,
`fuzz-pipeline-smoke`, and `crash-triage` binaries:

- `constraints.rs`, `generator.rs`, `ipc_coordinator.rs`, `leak_detector.rs`,
  `resource_mutator.rs`, `resources.rs`, `state_machine.rs`, `transactions.rs`:
  simulated resource/state-machine drafts superseded by `nilix-syz-fuzzer`.
- `continuous.rs`, `corpus_sync.rs`, `dashboard.rs`:
  early CI orchestration drafts superseded by `src/bin/continuous-fuzzer.rs`
  (`fuzz-pipeline-smoke`) and `src/bin/crash-triage.rs`.

All active modules in `fuzzer/` outside `archive/` (`src/`, `tests/`,
`crash_triage.rs`, `minimizer.rs`, `stateful_coverage.rs`, `main.rs`,
`corpus.rs`, `executor.rs`, `mutator.rs`, `seeds.rs`, `mod.rs`) are compiled
and verified by `cargo test --all-targets` and enforced by the inventory test
in `tests/scaffold_regression.rs`.
