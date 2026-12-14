#!/usr/bin/env python3
"""Fetch and stage an Alpine Linux musl sysroot for Nilix userspace rootfs builds.

Supports tiered self-hosting profiles built entirely on x86_64 musl:
  - tcc  : BusyBox + musl + musl-dev + tcc + make (~12 MiB installed)
  - gcc  : tcc + gcc + binutils + linux-headers + runtime libs (~172 MiB installed)
  - rust : gcc + rust + cargo + llvm/curl/tls libs (~575 MiB installed)

All downloaded APKINDEX and .apk files are cached locally under `--cache-dir`
so repeated rootfs builds are fast and deterministic.
"""
from __future__ import annotations

import argparse
import io
import os
from pathlib import Path
import shutil
import stat
import sys
import tarfile
import urllib.request
import zlib

DEFAULT_ALPINE_BRANCH = "v3.22"
DEFAULT_MIRROR = "https://dl-cdn.alpinelinux.org/alpine"
DEFAULT_ARCH = "x86_64"
DEFAULT_CACHE_DIR = Path(__file__).resolve().parent / ".cache" / f"alpine-{DEFAULT_ALPINE_BRANCH}"

PROFILES: dict[str, tuple[str, ...]] = {
    "base": (
        "musl",
        "busybox",
        "apk-tools",
    ),
    "x11": (
        "musl",
        "busybox",
        "apk-tools",
        "xorg-server",
        "xf86-video-fbdev",
        "xf86-input-evdev",
        "xkbcomp",
        "xkeyboard-config",
        "xinit",
        "xsetroot",
        "xrdb",
        "xauth",
        "openbox",
        "tint2",
        "xterm",
        "font-dejavu",
        "fontconfig",
    ),
    "wayland": (
        "musl",
        "busybox",
        "apk-tools",
        "weston",
        "weston-backend-drm",
        "weston-shell-desktop",
        "weston-terminal",
        "foot",
        "seatd",
        "eudev",
        "font-dejavu",
        "fontconfig",
        "xkeyboard-config",
    ),
    "tcc": (
        "musl",
        "musl-dev",
        "busybox",
        "tcc",
        "tcc-dev",
        "tcc-libs",
        "tcc-libs-static",
        "make",
    ),
    "gcc": (
        "musl",
        "musl-dev",
        "busybox",
        "tcc",
        "tcc-dev",
        "tcc-libs",
        "tcc-libs-static",
        "make",
        "gcc",
        "binutils",
        "linux-headers",
    ),
    "rust": (
        "musl",
        "musl-dev",
        "busybox",
        "tcc",
        "tcc-dev",
        "tcc-libs",
        "tcc-libs-static",
        "make",
        "gcc",
        "binutils",
        "linux-headers",
        "rust",
        "cargo",
    ),
}

# Standard POSIX / Linux CLI utilities provided by BusyBox when not already
# supplied by a dedicated package (such as GNU make, binutils, or nilix-*).
BUSYBOX_APPLETS: tuple[str, ...] = (
    "ash",
    "sh",
    "awk",
    "basename",
    "cat",
    "chmod",
    "chown",
    "clear",
    "cmp",
    "cp",
    "cut",
    "date",
    "dd",
    "df",
    "diff",
    "dirname",
    "dmesg",
    "du",
    "echo",
    "egrep",
    "env",
    "expr",
    "false",
    "fgrep",
    "find",
    "free",
    "grep",
    "gunzip",
    "gzip",
    "head",
    "hexdump",
    "hostname",
    "id",
    "ip",
    "kill",
    "less",
    "ln",
    "ls",
    "md5sum",
    "mkdir",
    "mktemp",
    "mount",
    "mv",
    "nproc",
    "od",
    "ping",
    "pkill",
    "printf",
    "ps",
    "pwd",
    "readlink",
    "realpath",
    "rm",
    "rmdir",
    "sed",
    "seq",
    "sha256sum",
    "sleep",
    "sort",
    "stat",
    "strings",
    "sync",
    "tail",
    "tar",
    "tee",
    "test",
    "[",
    "top",
    "touch",
    "tr",
    "true",
    "umount",
    "uname",
    "uniq",
    "uptime",
    "vi",
    "wc",
    "wget",
    "which",
    "whoami",
    "xargs",
    "yes",
)

APK_META_PREFIXES = (".PKGINFO", ".SIGN.", ".pre-", ".post-", ".trigger")


def download_cached(url: str, dest: Path) -> Path:
    if dest.is_file() and dest.stat().st_size > 0:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + f".tmp.{os.getpid()}")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "nilix-rootfs-builder/1.0"})
        with urllib.request.urlopen(req, timeout=60) as resp, tmp.open("wb") as out:
            shutil.copyfileobj(resp, out)
        os.replace(tmp, dest)
        return dest
    finally:
        if tmp.exists():
            tmp.unlink()


def load_apk_indexes(
    mirror: str,
    branch: str,
    arch: str,
    cache_dir: Path,
) -> tuple[dict[str, dict[str, str]], dict[str, list[str]]]:
    pkgs: dict[str, dict[str, str]] = {}
    provides: dict[str, list[str]] = {}
    for repo in ("main", "community"):
        idx_path = cache_dir / f"APKINDEX-{repo}.tar.gz"
        url = f"{mirror}/{branch}/{repo}/{arch}/APKINDEX.tar.gz"
        download_cached(url, idx_path)
        with tarfile.open(idx_path, mode="r:gz") as tf:
            member = tf.extractfile("APKINDEX")
            if member is None:
                raise RuntimeError(f"APKINDEX missing from {idx_path}")
            idx_text = member.read().decode("utf-8", errors="replace")
        for block in idx_text.split("\n\n"):
            fields: dict[str, str] = {}
            for line in block.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    fields[k] = v
            name = fields.get("P")
            if not name:
                continue
            fields["_repo"] = repo
            pkgs[name] = fields
            provides.setdefault(name, []).append(name)
            for prov in fields.get("p", "").split():
                key = prov.split("=")[0]
                provides.setdefault(key, []).append(name)
    return pkgs, provides


def resolve_packages(
    roots: list[str],
    pkgs: dict[str, dict[str, str]],
    provides: dict[str, list[str]],
) -> list[dict[str, str]]:
    selected: list[dict[str, str]] = []
    seen: set[str] = set()
    queue = list(roots)
    while queue:
        req = queue.pop(0)
        if not req or req.startswith("!"):
            continue
        key = req
        for sep in ("=", "<", ">", "~"):
            if sep in key:
                key = key.split(sep, 1)[0]
        if key in pkgs:
            pname = key
        elif key in provides:
            cands = provides[key]
            pname = next((c for c in cands if pkgs[c]["_repo"] == "main"), cands[0])
        else:
            raise RuntimeError(f"unresolved Alpine dependency {req!r}")
        if pname in seen:
            continue
        seen.add(pname)
        meta = pkgs[pname]
        selected.append(meta)
        for dep in meta.get("D", "").split():
            queue.append(dep)
    return selected


def iter_gzip_streams(raw: bytes) -> list[bytes]:
    """Decompress each concatenated gzip member in an Alpine .apk archive."""
    streams: list[bytes] = []
    buf = raw
    while buf:
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
        chunk = decomp.decompress(buf) + decomp.flush()
        streams.append(chunk)
        buf = decomp.unused_data
    return streams


def _safe_rel_path(name: str) -> Path | None:
    cleaned = name.lstrip("./")
    if not cleaned:
        return None
    if any(cleaned == p or cleaned.startswith(p) for p in APK_META_PREFIXES):
        return None
    rel = Path(cleaned)
    if rel.is_absolute() or ".." in rel.parts:
        raise RuntimeError(f"unsafe path in apk archive: {name!r}")
    return rel


def extract_apk(apk_path: Path, dest_root: Path) -> None:
    raw = apk_path.read_bytes()
    streams = iter_gzip_streams(raw)
    if not streams:
        raise RuntimeError(f"empty apk archive: {apk_path}")

    # An Alpine v2 .apk contains 1..3 gzipped tar streams:
    # [optional signature stream], control stream (.PKGINFO), data stream (payload).
    # Extract every non-metadata member from all streams in order.
    deferred_links: list[tuple[Path, Path]] = []
    for tar_bytes in streams:
        if not tar_bytes:
            continue
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            for member in tf.getmembers():
                rel = _safe_rel_path(member.name)
                if rel is None:
                    continue
                target = dest_root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    os.chmod(target, stat.S_IMODE(member.mode) or 0o755)
                elif member.issym():
                    if target.is_symlink() or target.is_file():
                        target.unlink()
                    elif target.is_dir():
                        shutil.rmtree(target)
                    os.symlink(member.linkname, target)
                elif member.islnk():
                    link_rel = _safe_rel_path(member.linkname)
                    if link_rel is not None:
                        deferred_links.append((dest_root / link_rel, target))
                elif member.isfile():
                    if target.is_symlink() or target.is_file():
                        target.unlink()
                    src_f = tf.extractfile(member)
                    if src_f is None:
                        continue
                    with src_f, target.open("wb") as out_f:
                        shutil.copyfileobj(src_f, out_f)
                    os.chmod(target, stat.S_IMODE(member.mode) or 0o644)

    for src_path, dst_path in deferred_links:
        if dst_path.is_symlink() or dst_path.is_file():
            dst_path.unlink()
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        os.link(src_path, dst_path)


def install_busybox_applets(sysroot: Path) -> None:
    busybox_bin = sysroot / "bin/busybox"
    if not busybox_bin.is_file():
        return
    bin_dir = sysroot / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    for applet in BUSYBOX_APPLETS:
        link_path = bin_dir / applet
        usr_bin_path = sysroot / "usr/bin" / applet
        if link_path.exists() or link_path.is_symlink():
            continue
        if usr_bin_path.exists() or usr_bin_path.is_symlink():
            continue
        os.symlink("/bin/busybox", link_path)


def stage_alpine_sysroot(
    out_dir: Path,
    profile: str,
    extra_pkgs: list[str] | None = None,
    cache_dir: Path = DEFAULT_CACHE_DIR,
    mirror: str = DEFAULT_MIRROR,
    branch: str = DEFAULT_ALPINE_BRANCH,
    arch: str = DEFAULT_ARCH,
) -> list[str]:
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}; expected one of {sorted(PROFILES)}")
    pkgs, provides = load_apk_indexes(mirror, branch, arch, cache_dir)
    roots = list(PROFILES[profile]) + list(extra_pkgs or [])
    resolved = resolve_packages(roots, pkgs, provides)

    out_dir.mkdir(parents=True, exist_ok=True)
    installed_names: list[str] = []
    for meta in resolved:
        name = meta["P"]
        ver = meta["V"]
        repo = meta["_repo"]
        filename = f"{name}-{ver}.apk"
        apk_path = cache_dir / repo / filename
        url = f"{mirror}/{branch}/{repo}/{arch}/{filename}"
        download_cached(url, apk_path)
        extract_apk(apk_path, out_dir)
        installed_names.append(f"{name}={ver}")

    install_busybox_applets(out_dir)

    # Ensure musl dynamic linker compatibility symlinks & library search path exist.
    lib_dir = out_dir / "lib"
    lib64_dir = out_dir / "lib64"
    etc_dir = out_dir / "etc"
    lib_dir.mkdir(parents=True, exist_ok=True)
    lib64_dir.mkdir(parents=True, exist_ok=True)
    etc_dir.mkdir(parents=True, exist_ok=True)

    loader_64 = lib64_dir / "ld-musl-x86_64.so.1"
    if not loader_64.exists() and not loader_64.is_symlink():
        os.symlink("/lib/ld-musl-x86_64.so.1", loader_64)
    libc_so = lib_dir / "libc.so"
    if not libc_so.exists() and not libc_so.is_symlink():
        os.symlink("/lib/ld-musl-x86_64.so.1", libc_so)
    (etc_dir / "ld-musl-x86_64.path").write_text(
        "/lib:/usr/local/lib:/usr/lib\n",
        encoding="utf-8",
    )

    return installed_names


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=sorted(PROFILES), default="tcc")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    parser.add_argument("--mirror", default=DEFAULT_MIRROR)
    parser.add_argument("--branch", default=DEFAULT_ALPINE_BRANCH)
    parser.add_argument("--extra-pkg", action="append", default=[])
    args = parser.parse_args(argv)

    installed = stage_alpine_sysroot(
        out_dir=args.out,
        profile=args.profile,
        extra_pkgs=args.extra_pkg,
        cache_dir=args.cache_dir,
        mirror=args.mirror,
        branch=args.branch,
    )
    print(f"ALPINE-SYSROOT-OK profile={args.profile} pkgs={len(installed)} out={args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
