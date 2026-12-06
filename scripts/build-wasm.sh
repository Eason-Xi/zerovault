#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/packages/zv-wasm-pkg"
CARGO_ONLY=false

if [[ "${1:-}" == "--cargo-only" ]]; then
  CARGO_ONLY=true
fi

echo "[zv-wasm] 检查 wasm32-unknown-unknown target..."
if ! rustup target list --installed | grep -qx "wasm32-unknown-unknown"; then
  echo "[zv-wasm] 未检测到 wasm32-unknown-unknown，尝试自动安装..."
  rustup target add wasm32-unknown-unknown
fi

if [[ "${CARGO_ONLY}" == "true" ]]; then
  echo "[zv-wasm] 仅执行 Cargo WASM 目标编译检查 (--cargo-only)..."
  cargo build --release --target wasm32-unknown-unknown -p zv-wasm --manifest-path "${ROOT_DIR}/Cargo.toml"
  echo "[zv-wasm] 构建成功: ${ROOT_DIR}/target/wasm32-unknown-unknown/release/zv_wasm.wasm"
  exit 0
fi

if command -v wasm-pack >/dev/null 2>&1; then
  echo "[zv-wasm] 检测到 wasm-pack，正在构建 JS/TS + WASM 包..."
  rm -rf "${OUT_DIR}"
  wasm-pack build "${ROOT_DIR}/crates/zv-wasm" \
    --target web \
    --out-dir "${OUT_DIR}" \
    --release
  echo "[zv-wasm] 构建完成，输出目录: ${OUT_DIR}"
  exit 0
fi

if command -v wasm-bindgen >/dev/null 2>&1; then
  echo "[zv-wasm] 检测到 wasm-bindgen CLI，正在执行两步构建..."
  cargo build --release --target wasm32-unknown-unknown -p zv-wasm --manifest-path "${ROOT_DIR}/Cargo.toml"
  rm -rf "${OUT_DIR}"
  mkdir -p "${OUT_DIR}"
  wasm-bindgen \
    --target web \
    --out-dir "${OUT_DIR}" \
    "${ROOT_DIR}/target/wasm32-unknown-unknown/release/zv_wasm.wasm"
  if [[ ! -f "${OUT_DIR}/package.json" ]]; then
    cat > "${OUT_DIR}/package.json" <<'EOF'
{
  "name": "zv-wasm",
  "version": "0.1.0",
  "type": "module",
  "files": [
    "zv_wasm_bg.wasm",
    "zv_wasm.js",
    "zv_wasm_bg.wasm.d.ts",
    "zv_wasm.d.ts"
  ],
  "module": "zv_wasm.js",
  "types": "zv_wasm.d.ts",
  "sideEffects": [
    "./snippets/*"
  ]
}
EOF
  fi
  echo "[zv-wasm] 构建完成，输出目录: ${OUT_DIR}"
  exit 0
fi

echo "[zv-wasm] 未检测到 wasm-pack 或 wasm-bindgen CLI，先执行纯 Cargo .wasm 构建验证..."
cargo build --release --target wasm32-unknown-unknown -p zv-wasm --manifest-path "${ROOT_DIR}/Cargo.toml"
echo ""
echo "[zv-wasm] 已生成原生 .wasm 二进制: ${ROOT_DIR}/target/wasm32-unknown-unknown/release/zv_wasm.wasm"
echo "[zv-wasm] 如需生成配套 JS/TS 胶水与 .d.ts 包到 packages/zv-wasm-pkg，请安装:"
echo "  cargo install wasm-pack   或   cargo install wasm-bindgen-cli"
echo "然后重新运行 ./scripts/build-wasm.sh"
