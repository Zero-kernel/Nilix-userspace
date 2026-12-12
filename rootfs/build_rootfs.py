#!/usr/bin/env python3
"""Reproducible FHS Ext3 rootfs image builder for Nilix Hybrid Userspace.

Packages:
  - Standard Linux FHS hierarchy (/bin, /sbin, /usr/bin, /lib, /lib64, /etc, /var, /opt, ...)
  - Host musl dynamic linker (/lib/ld-musl-x86_64.so.1 + /lib64/ld-musl-x86_64.so.1 + libc.so)
  - Nilix Rust core layer (static nilix-init + dynamic ET_DYN PIE nilixctl/nilix-net/nilix-sh/nilix-run)
  - Dynamic musl C verification binary (/usr/bin/musl-dyn-hello)
  - Optional dynamic musl BusyBox (--busybox)
  - Declarative /etc/nilix/services/*.conf, /etc/nilix/network.conf, /etc/os-release
  - Ready-to-run OCI bundle at /opt/oci-demo/ (config.json + lower/ overlayfs rootfs)
  - Optional /etc/nilix/boot-script.sh (--boot-script) for automated verification gates
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

USERSPACE_ROOT = Path(__file__).resolve().parents[1]
ROOTFS_DIR = USERSPACE_ROOT / "rootfs"
SYSTEM_DIR = USERSPACE_ROOT / "system"

DEFAULT_BUILD_EPOCH = 1700000000
DEFAULT_FS_UUID = "4e696c69-7852-4f6f-b466-733030303031"
DEFAULT_HASH_SEED = "4e696c69-7848-4153-b830-303030303031"
DEBUGFS_BANNER_RE = re.compile(r"^debugfs\s+\d+\.\d+(?:\.\d+)?\b")


def quote_debugfs_arg(value: str | Path) -> str:
    """Encode an operand for e2fsprogs debugfs command files (ss parser rules)."""
    text = str(value)
    if any(ch in text for ch in ("\n", "\r", "\x00")):
        raise ValueError(f"debugfs path contains unsupported control character: {text!r}")
    return '"' + text.replace('"', '""') + '"'

OCI_DEMO_CONFIG = {
    "ociVersion": "1.0.2",
    "hostname": "nilix-oci-demo",
    "process": {
        "args": ["/bin/musl-dyn-hello", "oci-container"],
        "env": [
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "TERM=vt100",
        ],
        "cwd": "/",
    },
    "root": {"path": "lower", "readonly": False},
    "annotations": {"org.nilix.rootfs.overlay": "true"},
    "linux": {
        "rootfsPropagation": "private",
        "namespaces": [
            {"type": "mount"},
            {"type": "uts"},
            {"type": "ipc"},
            {"type": "cgroup"},
        ],
        "cgroupsPath": "/nilix-oci-demo",
    },
}


def find_musl_loader() -> Path:
    for candidate in (
        "/lib/ld-musl-x86_64.so.1",
        "/lib64/ld-musl-x86_64.so.1",
        "/usr/lib/ld-musl-x86_64.so.1",
        "/usr/lib64/ld-musl-x86_64.so.1",
        "/usr/x86_64-linux-musl/lib64/libc.so",
    ):
        p = Path(candidate)
        if p.is_file():
            return p.resolve()
    raise RuntimeError("ld-musl-x86_64.so.1 not found on host (install musl / musl-tools)")


def compile_dyn_c_probe(out_bin: Path) -> None:
    musl_gcc = shutil.which("musl-gcc")
    if not musl_gcc:
        raise RuntimeError("musl-gcc not found in PATH")
    src = ROOTFS_DIR / "probes/musl_dyn_hello.c"
    subprocess.run(
        [
            musl_gcc,
            "-std=c11",
            "-O2",
            "-fPIE",
            "-pie",
            "-frandom-seed=nilix-musl-dyn-hello",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-o",
            str(out_bin),
            str(src),
        ],
        check=True,
    )
    readelf_l = subprocess.check_output(["readelf", "-l", str(out_bin)], text=True)
    if "ld-musl-x86_64.so.1" not in readelf_l:
        raise RuntimeError(f"{out_bin} missing ld-musl-x86_64.so.1 PT_INTERP")


def ensure_system_dist(dist_dir: Path) -> None:
    required = (
        dist_dir / "sbin/nilix-init",
        dist_dir / "sbin/nilix-net",
        dist_dir / "usr/bin/nilixctl",
        dist_dir / "usr/bin/nilix-sh",
        dist_dir / "usr/bin/nilix-run",
    )
    if all(p.is_file() for p in required):
        return
    subprocess.run(
        ["bash", str(SYSTEM_DIR / "build-musl.sh"), str(dist_dir)],
        check=True,
    )


def build_ext3_rootfs(
    out_img: Path,
    dist_dir: Path,
    size_mb: int = 64,
    boot_script: Path | None = None,
    busybox: Path | None = None,
) -> None:
    for tool in ("dd", "mkfs.ext3", "debugfs", "e2fsck", "readelf"):
        if not shutil.which(tool):
            raise RuntimeError(f"required host tool {tool!r} not found in PATH")

    ensure_system_dist(dist_dir)
    musl_loader = find_musl_loader()

    build_epoch = int(os.environ.get("SOURCE_DATE_EPOCH", str(DEFAULT_BUILD_EPOCH)))
    fs_env = {**os.environ, "E2FSPROGS_FAKE_TIME": str(build_epoch), "TZ": "UTC"}

    out_img.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="nilix-rootfs-", dir=out_img.parent) as td:
        td_path = Path(td)
        dyn_hello = td_path / "musl-dyn-hello"
        compile_dyn_c_probe(dyn_hello)

        oci_cfg = td_path / "oci-config.json"
        oci_cfg.write_text(json.dumps(OCI_DEMO_CONFIG, indent=2) + "\n", encoding="utf-8")
        oci_rel = td_path / "oci-release"
        oci_rel.write_text("NILIX_OCI_DEMO=1\n", encoding="utf-8")

        tmp_img = td_path / "rootfs.img"
        subprocess.run(
            ["dd", "if=/dev/zero", f"of={tmp_img}", "bs=1M", f"count={size_mb}", "status=none"],
            check=True,
        )
        subprocess.run(
            [
                "mkfs.ext3",
                "-q",
                "-F",
                "-b",
                "4096",
                "-I",
                "256",
                "-J",
                "size=4",
                "-L",
                "nilix-rootfs",
                "-U",
                DEFAULT_FS_UUID,
                "-E",
                f"hash_seed={DEFAULT_HASH_SEED}",
                str(tmp_img),
            ],
            check=True,
            env=fs_env,
        )

        dirs_created: set[str] = set()
        copied_files: list[tuple[Path, str]] = []
        cmds: list[str] = []

        def stamp_inode(path_str: str) -> None:
            q_path = quote_debugfs_arg(path_str)
            for field in ("atime", "ctime", "mtime", "crtime"):
                cmds.append(f"set_inode_field {q_path} {field} @{build_epoch}")

        def ensure_dir(path_str: str) -> None:
            cur = ""
            for part in path_str.strip("/").split("/"):
                if not part:
                    continue
                cur += "/" + part
                if cur not in dirs_created:
                    cmds.append(f"mkdir {quote_debugfs_arg(cur)}")
                    stamp_inode(cur)
                    dirs_created.add(cur)

        def write_file(src: Path, dst: str, mode: str) -> None:
            ensure_dir(str(Path(dst).parent))
            cmds.append(f"write {quote_debugfs_arg(src)} {quote_debugfs_arg(dst)}")
            cmds.append(f"set_inode_field {quote_debugfs_arg(dst)} mode {mode}")
            stamp_inode(dst)
            copied_files.append((src, dst))

        def add_symlink(link_path: str, target: str) -> None:
            ensure_dir(str(Path(link_path).parent))
            cmds.append(f"symlink {quote_debugfs_arg(link_path)} {quote_debugfs_arg(target)}")
            stamp_inode(link_path)

        # 1. Standard Linux FHS directory skeleton
        for d in (
            "/bin",
            "/sbin",
            "/usr/bin",
            "/usr/sbin",
            "/usr/local/bin",
            "/usr/local/sbin",
            "/lib",
            "/lib64",
            "/usr/lib",
            "/usr/lib64",
            "/etc/nilix/services",
            "/var/log/nilix",
            "/var/run",
            "/tmp",
            "/run",
            "/proc",
            "/sys",
            "/dev",
            "/root",
            "/home",
            "/opt/oci-demo/lower/bin",
            "/opt/oci-demo/lower/lib",
            "/opt/oci-demo/lower/lib64",
            "/opt/oci-demo/lower/etc",
            "/opt/oci-demo/lower/proc",
            "/opt/oci-demo/lower/dev",
            "/opt/oci-demo/lower/tmp",
        ):
            ensure_dir(d)

        # 2. musl dynamic linker & shared C runtime
        write_file(musl_loader, "/lib/ld-musl-x86_64.so.1", "0100755")
        add_symlink("/lib64/ld-musl-x86_64.so.1", "/lib/ld-musl-x86_64.so.1")
        add_symlink("/lib/libc.so", "/lib/ld-musl-x86_64.so.1")
        add_symlink("/usr/lib/libc.so", "/lib/ld-musl-x86_64.so.1")

        # 3. Nilix Rust core services & CLIs
        write_file(dist_dir / "sbin/nilix-init", "/sbin/nilix-init", "0100755")
        add_symlink("/sbin/init", "/sbin/nilix-init")
        write_file(dist_dir / "sbin/nilix-net", "/sbin/nilix-net", "0100755")
        write_file(dist_dir / "usr/bin/nilixctl", "/usr/bin/nilixctl", "0100755")
        write_file(dist_dir / "usr/bin/nilix-sh", "/usr/bin/nilix-sh", "0100755")
        write_file(dist_dir / "usr/bin/nilix-run", "/usr/bin/nilix-run", "0100755")
        add_symlink("/bin/nilix-sh", "/usr/bin/nilix-sh")
        add_symlink("/bin/sh", "/usr/bin/nilix-sh")

        # 4. Dynamic musl C verification binary
        write_file(dyn_hello, "/usr/bin/musl-dyn-hello", "0100755")

        # 5. Optional dynamic musl BusyBox
        if busybox is not None:
            write_file(busybox, "/bin/busybox", "0100755")
            for applet in (
                "ash",
                "cat",
                "cp",
                "cut",
                "grep",
                "head",
                "ls",
                "mkdir",
                "mv",
                "ps",
                "rm",
                "sed",
                "sleep",
                "sort",
                "stat",
                "sync",
                "tail",
                "tr",
                "uname",
                "uniq",
                "wc",
            ):
                add_symlink(f"/bin/{applet}", "/bin/busybox")

        # 6. Default /etc files & service units
        etc_root = ROOTFS_DIR / "etc"
        for src in sorted(etc_root.rglob("*")):
            if src.is_file():
                rel = src.relative_to(etc_root).as_posix()
                write_file(src, f"/etc/{rel}", "0100644")

        # 7. OCI demo bundle at /opt/oci-demo/
        write_file(oci_cfg, "/opt/oci-demo/config.json", "0100644")
        write_file(musl_loader, "/opt/oci-demo/lower/lib/ld-musl-x86_64.so.1", "0100755")
        add_symlink("/opt/oci-demo/lower/lib64/ld-musl-x86_64.so.1", "/lib/ld-musl-x86_64.so.1")
        add_symlink("/opt/oci-demo/lower/lib/libc.so", "/lib/ld-musl-x86_64.so.1")
        write_file(dyn_hello, "/opt/oci-demo/lower/bin/musl-dyn-hello", "0100755")
        write_file(oci_rel, "/opt/oci-demo/lower/etc/oci-release", "0100644")

        # 8. Optional boot verification script
        if boot_script is not None:
            write_file(boot_script, "/etc/nilix/boot-script.sh", "0100755")

        # Normalize root directory timestamps after all entries are populated.
        stamp_inode("/")
        for d in sorted(dirs_created):
            stamp_inode(d)

        cmd_file = td_path / "debugfs.cmds"
        cmd_file.write_text("\n".join(cmds) + "\n", encoding="utf-8")
        res = subprocess.run(
            ["debugfs", "-w", "-f", str(cmd_file), str(tmp_img)],
            capture_output=True,
            text=True,
            check=True,
            env=fs_env,
        )
        unexpected_stderr = [
            line
            for line in res.stderr.splitlines()
            if line.strip() and not DEBUGFS_BANNER_RE.match(line.strip())
        ]
        if unexpected_stderr:
            raise RuntimeError(
                "debugfs reported errors while populating rootfs:\n"
                + "\n".join(unexpected_stderr)
            )

        subprocess.run(["e2fsck", "-fn", str(tmp_img)], check=True, stdout=subprocess.DEVNULL)

        # Verify every copied file byte-for-byte from the image so silent block
        # allocation failures or sparse holes can never produce a corrupt rootfs.
        verify_dir = td_path / "verify"
        verify_dir.mkdir()
        dump_cmds: list[str] = []
        verify_pairs: list[tuple[Path, str, Path]] = []
        for idx, (src, dst) in enumerate(copied_files):
            dumped = verify_dir / f"file_{idx:04d}"
            dump_cmds.append(f"dump {quote_debugfs_arg(dst)} {quote_debugfs_arg(dumped)}")
            verify_pairs.append((src, dst, dumped))
        dump_cmd_file = td_path / "verify.cmds"
        dump_cmd_file.write_text("\n".join(dump_cmds) + "\n", encoding="utf-8")
        vres = subprocess.run(
            ["debugfs", "-f", str(dump_cmd_file), str(tmp_img)],
            capture_output=True,
            text=True,
            check=True,
            env=fs_env,
        )
        verify_stderr = [
            line
            for line in vres.stderr.splitlines()
            if line.strip() and not DEBUGFS_BANNER_RE.match(line.strip())
        ]
        if verify_stderr:
            raise RuntimeError(
                "debugfs reported errors while verifying copied files:\n"
                + "\n".join(verify_stderr)
            )
        for src, dst, dumped in verify_pairs:
            if not dumped.is_file():
                raise RuntimeError(f"copied file missing from rootfs image: {dst}")
            expected_digest = hashlib.sha256(src.read_bytes()).hexdigest()
            actual_digest = hashlib.sha256(dumped.read_bytes()).hexdigest()
            if actual_digest != expected_digest:
                raise RuntimeError(
                    f"copied file content mismatch for {dst}: "
                    f"expected sha256={expected_digest}, got {actual_digest}"
                )

        shutil.move(str(tmp_img), str(out_img))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOTFS_DIR / "out/nilix-rootfs.img",
        help="Output Ext3 rootfs image path",
    )
    parser.add_argument(
        "--dist",
        type=Path,
        default=SYSTEM_DIR / "target/musl-dist",
        help="Directory with prebuilt musl Rust binaries",
    )
    parser.add_argument("--size-mb", type=int, default=64)
    parser.add_argument("--boot-script", type=Path, default=None)
    parser.add_argument("--busybox", type=Path, default=None)
    args = parser.parse_args(argv)

    build_ext3_rootfs(
        out_img=args.out,
        dist_dir=args.dist,
        size_mb=args.size_mb,
        boot_script=args.boot_script,
        busybox=args.busybox,
    )
    print(f"ROOTFS-BUILD-OK img={args.out} size_mb={args.size_mb}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
