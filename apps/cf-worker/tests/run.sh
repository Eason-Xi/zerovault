#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo_target="$PWD/.wrangler/cargo"

if [[ -z "${ZV_WASM_PKG_DIR:-}" ]]; then
  export ZV_WASM_PKG_DIR="$PWD/.wrangler/test-wasm"
  if ! command -v wasm-bindgen >/dev/null; then
    printf '%s\n' '请安装与仓库 Cargo.lock 一致的 wasm-bindgen-cli。' >&2
    exit 1
  fi
  CARGO_TARGET_DIR="$cargo_target" cargo build --locked --release --target wasm32-unknown-unknown -p zv-wasm
  wasm-bindgen --target web --out-dir "$ZV_WASM_PKG_DIR" \
    "$cargo_target/wasm32-unknown-unknown/release/zv_wasm.wasm"
fi

if [[ -z "${ZV_CLI_BIN:-}" ]]; then
  CARGO_TARGET_DIR="$cargo_target" cargo build --locked -p zv-cli
  export ZV_CLI_BIN="$cargo_target/debug/zv"
fi

exec bun test tests
