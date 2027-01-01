#!/usr/bin/env bash
# Non-destructive isolated host build for nilix-syz-fuzzer.
# Never removes shared target directories or mutates parent userspace/.cargo.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MANIFEST_PATH="${SCRIPT_DIR}/Cargo.toml"
HOST_TARGET="${NILIX_SYZ_HOST_TARGET:-x86_64-unknown-linux-gnu}"
TARGET_DIR="${NILIX_SYZ_TARGET_DIR:-${CARGO_TARGET_DIR:-${SCRIPT_DIR}/target/host-isolated}}"

EXTRA_ARGS=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --target-dir)
            if [[ $# -lt 2 ]]; then
                echo "error: --target-dir requires a directory argument" >&2
                exit 2
            fi
            TARGET_DIR="$2"
            shift 2
            ;;
        --target-dir=*)
            TARGET_DIR="${1#--target-dir=}"
            shift
            ;;
        --target)
            if [[ $# -lt 2 ]]; then
                echo "error: --target requires a target triple" >&2
                exit 2
            fi
            HOST_TARGET="$2"
            shift 2
            ;;
        --target=*)
            HOST_TARGET="${1#--target=}"
            shift
            ;;
        *)
            EXTRA_ARGS+=("$1")
            shift
            ;;
    esac
done

CARGO_ENV="${CARGO_HOME:-${HOME}/.cargo}/env"
if [[ -f "$CARGO_ENV" ]]; then
    # shellcheck disable=SC1090
    source "$CARGO_ENV"
fi

TOOLCHAIN_ARGS=()
if [[ -n "${NILIX_SYZ_TOOLCHAIN:-}" ]]; then
    TOOLCHAIN_ARGS=("+${NILIX_SYZ_TOOLCHAIN#+}")
elif command -v rustup >/dev/null 2>&1 && rustup toolchain list 2>/dev/null | grep -q '^nightly-2025-12-08'; then
    TOOLCHAIN_ARGS=("+nightly-2025-12-08")
fi

echo "=== Building Nilix Syzkaller-Style Fuzzer (Isolated) ==="
echo "Manifest:   ${MANIFEST_PATH}"
echo "Target:     ${HOST_TARGET}"
echo "Target dir: ${TARGET_DIR}"

env -u CARGO_BUILD_STD -u CARGO_UNSTABLE_BUILD_STD -u CARGO_ENCODED_RUSTFLAGS RUSTFLAGS="" \
    cargo "${TOOLCHAIN_ARGS[@]}" build --release --locked \
    --manifest-path "${MANIFEST_PATH}" \
    --target "${HOST_TARGET}" \
    --target-dir "${TARGET_DIR}" \
    "${EXTRA_ARGS[@]}"

BIN_PATH="${TARGET_DIR}/${HOST_TARGET}/release/nilix-syz-fuzzer"
echo "=== Build Complete ==="
ls -lh "${BIN_PATH}"
