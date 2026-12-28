#!/usr/bin/env bash
set -euo pipefail

# Builds native #![no_std] static ET_EXEC ELF64 binaries for Redox OS 0.9.0 x86_64.
# Uses the shared streaming FIPS 180-4 SHA-256 / RFC 2104 HMAC-SHA256 library crate.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
UL_DIR="${1:-$REPO_ROOT/redox-userland}"
OUT_DIR="$UL_DIR/out"
LD_BIN="$(command -v ld.bfd || command -v ld)"

mkdir -p "$OUT_DIR"

rustc --edition 2021 --crate-type lib --crate-name temple_redox_userland -O \
  -C panic=abort -C opt-level=s -C relocation-model=static \
  --cfg 'feature="redox-bare"' \
  --target x86_64-unknown-linux-musl \
  "$UL_DIR/src/lib.rs" -o "$OUT_DIR/libtemple_redox_userland.rlib"

for bin in redox_pipid temple_shell; do
  OUT_NAME="$(echo "$bin" | tr _ -)"
  rustc --edition 2021 --crate-type bin -O \
    -C panic=abort -C opt-level=s -C relocation-model=static \
    -C link-self-contained=no \
    -C "linker=$LD_BIN" -C linker-flavor=ld \
    -C link-arg=-m -C link-arg=elf_x86_64 \
    -C link-arg=-static -C link-arg=--no-dynamic-linker -C link-arg=--build-id=none \
    -C link-arg=--gc-sections -C link-arg=-s -C link-arg="-T$UL_DIR/linker.ld" \
    --cfg 'feature="redox-bare"' \
    --extern "temple_redox_userland=$OUT_DIR/libtemple_redox_userland.rlib" \
    --target x86_64-unknown-linux-musl \
    "$UL_DIR/src/bin/${bin}.rs" -o "$OUT_DIR/${OUT_NAME}"
  ls -lh "$OUT_DIR/${OUT_NAME}"
done
