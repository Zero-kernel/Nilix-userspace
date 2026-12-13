#!/usr/bin/env bash
# Build Nilix hybrid Rust userspace binaries for x86_64-unknown-linux-musl:
#   - nilix-init: static musl binary (bootstraps PID 1 before FHS /lib symlink exists)
#   - nilixctl, nilix-net, nilix-sh, nilix-run: pure dynamic ET_DYN PIE musl binaries
#     depending strictly on /lib/ld-musl-x86_64.so.1 (verified via readelf)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${1:-$SCRIPT_DIR/target/musl-dist}"
TARGET="x86_64-unknown-linux-musl"
WRAPPER="$SCRIPT_DIR/musl-dyn-gcc.sh"

mkdir -p "$OUT_DIR/sbin" "$OUT_DIR/usr/bin"

SYSROOT="$(rustc --print sysroot)"
if [ ! -d "$SYSROOT/lib/rustlib/$TARGET/lib" ]; then
    echo "ERROR: Rust target '$TARGET' is not installed for the active toolchain." >&2
    echo "Install it with: rustup target add $TARGET" >&2
    exit 2
fi

echo "=== [1/2] Building static musl nilix-init (PID 1 bootstrapper) ==="
RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --manifest-path "$SCRIPT_DIR/Cargo.toml" \
        --release --target "$TARGET" \
        --target-dir "$SCRIPT_DIR/target/musl-static" \
        --bin nilix-init

cp "$SCRIPT_DIR/target/musl-static/$TARGET/release/nilix-init" "$OUT_DIR/sbin/nilix-init"
chmod 0755 "$OUT_DIR/sbin/nilix-init"

echo "=== [2/2] Building dynamic ET_DYN PIE musl core services & tools ==="
if ! command -v musl-gcc >/dev/null 2>&1; then
    echo "ERROR: musl-gcc not found in PATH (required for dynamic musl linking)" >&2
    exit 2
fi
chmod +x "$WRAPPER"

NILIX_RUST_SYSROOT="$(rustc --print sysroot)" \
RUSTFLAGS="-C target-feature=-crt-static -C linker=$WRAPPER -C linker-flavor=gcc -C link-arg=-pie" \
    cargo build --manifest-path "$SCRIPT_DIR/Cargo.toml" \
        --release --target "$TARGET" \
        --target-dir "$SCRIPT_DIR/target/musl-dynamic" \
        --bin nilixctl \
        --bin nilix-net \
        --bin nilix-sh \
        --bin nilix-run \
        --bin nilix-install

cp "$SCRIPT_DIR/target/musl-dynamic/$TARGET/release/nilix-net" "$OUT_DIR/sbin/nilix-net"
cp "$SCRIPT_DIR/target/musl-dynamic/$TARGET/release/nilix-install" "$OUT_DIR/sbin/nilix-install"
cp "$SCRIPT_DIR/target/musl-dynamic/$TARGET/release/nilixctl"  "$OUT_DIR/usr/bin/nilixctl"
cp "$SCRIPT_DIR/target/musl-dynamic/$TARGET/release/nilix-sh"  "$OUT_DIR/usr/bin/nilix-sh"
cp "$SCRIPT_DIR/target/musl-dynamic/$TARGET/release/nilix-run" "$OUT_DIR/usr/bin/nilix-run"
chmod 0755 "$OUT_DIR/sbin/nilix-net" "$OUT_DIR/sbin/nilix-install" "$OUT_DIR/usr/bin/nilixctl" "$OUT_DIR/usr/bin/nilix-sh" "$OUT_DIR/usr/bin/nilix-run"

echo "=== Verifying ELF types, PT_INTERP, and pure musl DT_NEEDED ==="
for bin in "$OUT_DIR/sbin/nilix-net" "$OUT_DIR/sbin/nilix-install" "$OUT_DIR/usr/bin/nilixctl" "$OUT_DIR/usr/bin/nilix-sh" "$OUT_DIR/usr/bin/nilix-run"; do
    if ! readelf -h "$bin" | grep -q 'Type:[[:space:]]*DYN'; then
        echo "ERROR: $bin is not ET_DYN" >&2
        exit 1
    fi
    if ! readelf -l "$bin" | grep -q 'ld-musl-x86_64.so.1'; then
        echo "ERROR: $bin missing ld-musl-x86_64.so.1 PT_INTERP" >&2
        exit 1
    fi
    needed="$(readelf -d "$bin" | grep '(NEEDED)' || true)"
    if [ -z "$needed" ]; then
        echo "ERROR: $bin missing DT_NEEDED" >&2
        exit 1
    fi
    if echo "$needed" | grep -qE 'libgcc_s|libc\.so\.6'; then
        echo "ERROR: $bin has forbidden non-musl dependency:\n$needed" >&2
        exit 1
    fi
done

ls -lh "$OUT_DIR/sbin/" "$OUT_DIR/usr/bin/"
echo "MUSL-BUILD-OK out=$OUT_DIR"
