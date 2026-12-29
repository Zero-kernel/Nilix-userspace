# Nilix Userspace Architecture & Phased Plan

## 1. Design Philosophy: Hybrid Rust Core + musl Linux ABI Ecosystem

Nilix userspace intentionally combines two complementary strengths rather than choosing an extreme:

1. **Self-built Rust Core System Layer (`system/`)**
   - Memory-safe, auditable, zero-bloat Rust binaries for the critical OS control plane:
     - **`nilix-init`** (PID 1 & declarative service supervisor)
     - **`nilixctl`** (service & system control CLI over `/run/nilix/init.sock`)
     - **`nilix-net`** (interface, loopback, route, and DNS configurator)
     - **`nilix-sh`** (interactive & scriptable POSIX-style Rust shell)
     - **`nilix-run`** (OCI Runtime Spec v1.0 container runtime using Nilix overlayfs, namespaces, cgroup v2, and pivot_root/chroot)
     - **`nilix-ipc`** (shared control protocol, unit parser, and Linux syscall/ioctl wrappers)
   - Built for `x86_64-unknown-linux-musl` so every Rust system service uses the exact same Linux ABI and dynamic musl libc (`ld-musl-x86_64.so.1`) as third-party software (with static-musl fallback available for early-boot / rescue init).

2. **Full Linux ABI / musl Dynamic-Linking Ecosystem Base (`rootfs/`)**
   - Standard Linux Filesystem Hierarchy Standard (FHS): `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/lib`, `/lib64`, `/usr/lib`, `/usr/lib64`, `/etc`, `/proc`, `/sys`, `/dev`, `/tmp`, `/run`, `/var/log`, `/root`, `/home`, `/mnt`, `/opt`.
   - Ships `ld-musl-x86_64.so.1` as the dynamic loader in `/lib` and `/lib64`.
   - Directly executes unmodified Linux musl dynamically-linked binaries (BusyBox, Dropbear, Python, C/C++ `musl-gcc` programs, standard `x86_64-unknown-linux-musl` Rust binaries) alongside Nilix's own Rust core services without binary patching or custom ABIs.

3. **Zero-Regression Kernel Verification Compatibility**
   - All existing kernel bring-up artifacts (`src/` `no_std` crate, `*.c` probes, `fuzzer/`, `nilix-syz-fuzzer/`) remain intact at their historical paths so every existing `Zero-kernel/Nilix` CI, fuzzing, and conformance gate continues passing without disruption.

## 2. Layered Architecture

```
┌────────────────────────────────────────────────────────────────────┐
│                Standard Linux musl Ecosystem (FHS)                 │
│   BusyBox (ET_DYN) │ Dropbear │ Python │ musl C/C++ │ Rust crates  │
├────────────────────────────────────────────────────────────────────┤
│              Nilix Rust Core Services & Tools (system/)            │
│   nilix-init (PID 1) │ nilixctl │ nilix-net │ nilix-sh │ nilix-run │
├────────────────────────────────────────────────────────────────────┤
│                Shared Dynamic Linker & C Runtime                   │
│             /lib/ld-musl-x86_64.so.1 (musl libc ABI)               │
├────────────────────────────────────────────────────────────────────┤
│              Nilix Kernel Linux x86_64 Syscall ABI                 │
│  VFS/Ext3/OverlayFS │ Net/Netlink │ Namespaces/Cgroupv2 │ Seccomp  │
└────────────────────────────────────────────────────────────────────┘
```

## 3. Repository Layout

```
userspace/ (Zero-kernel/Nilix-userspace)
├── DESIGN.md               # This architecture & phased plan
├── README.md               # Repository overview & build guide
├── system/                 # Hybrid Rust userspace workspace (x86_64-unknown-linux-musl)
│   ├── Cargo.toml
│   ├── crates/
│   │   ├── nilix-ipc/      # Control socket protocol, service unit parser, sys helpers
│   │   ├── nilix-init/     # PID 1 early mount, FHS setup, service supervisor, AF_UNIX server
│   │   ├── nilixctl/       # System & service control CLI
│   │   ├── nilix-net/      # Network interface/route/DNS configurator
│   │   ├── nilix-sh/       # Interactive & scriptable Rust shell
│   │   └── nilix-run/      # Lightweight OCI v1.0 container runtime
├── rootfs/                 # Reproducible FHS rootfs overlay & Ext3 image builder
│   ├── build_rootfs.py     # Builds bootable FHS Ext3 image (Rust core + musl libs + optional BusyBox)
│   └── etc/                # Default /etc templates (os-release, hosts, nilix/services/*)
├── src/                    # Legacy no_std bare-metal Ring-3 prototype (kept for kernel gates)
├── *.c                     # Kernel verification & conformance probes (hello_musl, busybox_init, oci, ...)
├── fuzzer/                 # Host crash triage & fuzzing tooling
└── nilix-syz-fuzzer/       # Syzkaller-style QEMU fuzzer & guest executor
```

## 4. Phased Implementation Plan

### Phase 0: Repository Separation & Submodule Integration
- Create `Zero-kernel/Nilix-userspace` preserving full git history of `userspace/`.
- Import `Zero-kernel/Nilix-userspace` as the `userspace` git submodule in `Zero-kernel/Nilix`.
- Update Nilix CI workflows (`submodules: true`), Dependabot, labeler, and license metadata.

### Phase 1: `system/` Rust Workspace & `nilix-ipc` Foundation
- Establish the Cargo workspace in `system/` targeting `x86_64-unknown-linux-musl` (supporting dynamic ET_DYN PIE linking against `/lib/ld-musl-x86_64.so.1` and static fallback).
- Implement `nilix-ipc`:
  - Declarative service unit format (`/etc/nilix/services/*.conf`) + dependency topological sorter.
  - Line-framed JSON/KV control protocol over `/run/nilix/init.sock` (`AF_UNIX` `SOCK_STREAM`).
  - Safe wrappers around Linux mount, sethostname, reboot, ioctl, waitpid, and namespace syscalls.

### Phase 2: `nilix-init` (PID 1 & Supervisor) + `nilixctl`
- Bootstraps `/proc`, `/sys`, `/dev`, `/dev/pts`, `/dev/shm`, `/tmp`, `/run`, `/sys/fs/cgroup`.
- Ensures FHS dynamic linker paths (`/lib`, `/lib64`, `/usr/lib`, `/usr/lib64`) when booted from `/mnt` or directly from rootfs.
- Supervises services in topological order with `SIGCHLD` orphan reaping, restart policies (`no`, `on-failure`, `always`), bounded restart backoff, and per-service log redirection (`/var/log/nilix/<name>.log`).
- Serves `/run/nilix/init.sock` so `nilixctl` can inspect and control running services (`list`, `status`, `start`, `stop`, `restart`, `shutdown`, `reboot`) as well as inspect kernel state (`sysinfo`, `ps`, `mounts`, `mem`).

### Phase 3: `nilix-net` + `nilix-sh`
- `nilix-net`: brings up `lo` (`127.0.0.1/8`) and `eth0` via Linux socket ioctls (`SIOCSIFFLAGS`, `SIOCSIFADDR`, `SIOCSIFNETMASK`, `SIOCADDRT`), reads `/etc/nilix/network.conf`, writes `/etc/resolv.conf` and `/etc/hosts`, supports `up`, `status`, and TCP connectivity checks.
- `nilix-sh`: real interactive & scriptable Rust shell with quoting/escaping, `$VAR` expansion, multi-stage pipelines (`|`), redirections (`<`, `>`, `>>`, `2>`, `2>&1`), logical operators (`;`, `&&`, `||`), background jobs (`&`), built-ins, and `PATH` execution of both Rust and dynamic musl binaries.

### Phase 4: `nilix-run` (OCI Container Runtime)
- Implements a subset of OCI Runtime Spec v1.0. Commands are `run`, `state`, `list`, `kill`, `delete`, and `spec`.
- The process inherits standard input, output, and error. Omit `process.terminal` or set it to `false`. Requests for a PTY or a `process.consoleSize` are rejected during parsing. An explicit `process.user` must specify UID and GID 0 with no supplementary groups.
- Supports new `uts`, `ipc`, `cgroup`, `mount`, and `network` namespaces. Joining existing namespaces and creating `pid` or `user` namespaces are unsupported.
- The generated spec sets `linux.cgroupsPath` to `/nilix-containers`. Omit the field to inherit the launcher's cgroup. Explicit placement needs root or delegated cgroup v2 permissions. The launcher creates missing directories and opens `cgroup.procs` before forking, then migrates the child and verifies membership before releasing it. Cgroup delegation alone does not grant permission to change credentials, unshare namespaces, or use `chroot`.
- Uses the configured rootfs directly or with an overlayfs layer, mounts private `/proc` and `/dev` with a mount namespace, sets hostname/cwd/env, isolates the root with `chroot`, and tracks state under `/run/nilix/containers/<id>/state.json`.

### Phase 5: Reproducible FHS Rootfs Builder & End-to-End QEMU Verification Gate
- `rootfs/build_rootfs.py` constructs a clean Ext3 FHS disk image containing:
  - `/lib/ld-musl-x86_64.so.1` + `/lib64/ld-musl-x86_64.so.1`
  - Dynamically linked Rust core binaries (`nilix-init`, `nilixctl`, `nilix-net`, `nilix-sh`, `nilix-run`)
  - Default `/etc/nilix/` service units & network config
  - Optional dynamically linked BusyBox + musl C probe verifying mixed Rust + standard Linux binary execution
- End-to-end QEMU boot gate (`scripts/gates/userspace_rootfs_gate.py` in Nilix) boots the real Nilix kernel with `nilix-init` as PID 1, exercises service supervision, `nilixctl` IPC, `nilix-net`, `nilix-sh` pipelines + dynamic musl binaries, `nilix-run` OCI container isolation, clean shutdown, and `e2fsck -fn`.
