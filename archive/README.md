# Retired Rust guest drafts

These files are historical sources only. Neither is a Cargo target or a
supported guest. Use [nilix_syz_executor.c](../nilix_syz_executor.c) for the
supported C guest executor.

- `fuzz_executor.rs` used `Vec` without providing a freestanding allocator.
- `syscall_fuzzer.rs` used mutable global state, could block on stdin, and
  left successful file opens and memory mappings live.

The maintained Rust KCOV probe is built with `cargo build --release --bin kcov_test`.
