# Nilix Userspace (`Zero-kernel/Nilix-userspace`)

Hybrid userspace for the [Nilix](https://github.com/Zero-kernel/Nilix) operating system, imported as the `userspace/` git submodule of `Zero-kernel/Nilix`.

## Architecture

Nilix Userspace combines:

- **Self-built Rust core services & CLIs** (`system/`): `nilix-init` (PID 1 & service supervisor), `nilixctl`, `nilix-net`, `nilix-sh`, and `nilix-run` (OCI container runtime), compiled against `x86_64-unknown-linux-musl`.
- **Full musl dynamic-linking Linux ABI base** (`rootfs/`): standard Linux FHS layout with `/lib/ld-musl-x86_64.so.1`, capable of running unmodified dynamic Linux musl binaries (BusyBox, Dropbear, Python, C/Rust programs) alongside Nilix's Rust core services.
- **Kernel bring-up & verification probes**: legacy `no_std` Ring-3 crate (`src/`), C ABI/conformance/stress probes (`*.c`), and fuzzing tooling (`fuzzer/`, `nilix-syz-fuzzer/`).

See [DESIGN.md](DESIGN.md) for the complete architecture and phased implementation roadmap.

## Quick Start (inside Nilix checkout)

```bash
# Initialize submodule in Zero-kernel/Nilix
git submodule update --init userspace

# Run host unit tests for the hybrid Rust system workspace
cargo test --manifest-path userspace/system/Cargo.toml

# Build dynamically linked musl system binaries
bash userspace/system/build-musl.sh

# Run end-to-end Nilix QEMU userspace rootfs boot gate (from Nilix root)
make userspace-rootfs-gate
```

## Licensing

See [REUSE.toml](REUSE.toml) and `LICENSES/` for exact per-path SPDX license assignments:

- Rust core services (`system/`), `rootfs/`, and `src/` core library: `Apache-2.0`
- Fuzzing/test scaffolding (`fuzzer/`, `nilix-syz-fuzzer/`, test binaries): `AGPL-3.0-or-later`
- C probes built with `musl-gcc`: `GPL-3.0-or-later`
- Documentation: `CC-BY-4.0`
