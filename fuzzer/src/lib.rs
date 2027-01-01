//! Shared, host-testable pieces of the Nilix fuzzing pipeline.
//!
//! Exposes the byte-oriented crash triage module alongside the sequence
//! minimizer and stateful coverage collector so every active host-testable
//! module and unit test in `fuzzer/` is compiled and exercised by normal Cargo
//! test and clippy builds.

extern crate alloc;

#[path = "../crash_triage.rs"]
pub mod crash_triage;

#[path = "../minimizer.rs"]
pub mod minimizer;

#[path = "../stateful_coverage.rs"]
pub mod stateful_coverage;
