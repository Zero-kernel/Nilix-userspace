#!/usr/bin/env bash
# Linker wrapper for dynamically linked x86_64-unknown-linux-musl Rust binaries.
# Replaces `-lgcc_s` with rustup's musl-native self-contained `libunwind.a` so
# produced ET_DYN PIE binaries depend strictly on `ld-musl-x86_64.so.1` (`libc.so`)
# with zero glibc `libgcc_s.so.1` runtime coupling.
set -euo pipefail

SYSROOT="${NILIX_RUST_SYSROOT:-$(rustc --print sysroot)}"
LIBUNWIND="$SYSROOT/lib/rustlib/x86_64-unknown-linux-musl/lib/self-contained/libunwind.a"

args=()
replaced=0
for a in "$@"; do
    case "$a" in
        -lgcc_s|-l:libgcc_s.so.1)
            replaced=1
            ;;
        *)
            args+=("$a")
            ;;
    esac
done

if [ "$replaced" = 1 ]; then
    if [ ! -f "$LIBUNWIND" ]; then
        echo "ERROR: missing musl self-contained libunwind.a at $LIBUNWIND" >&2
        exit 1
    fi
    args+=("$LIBUNWIND")
fi

exec musl-gcc "${args[@]}"
