#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ndk_version=27.2.12479018
sdk_dir="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
if [[ -z "${ANDROID_NDK_HOME:-}" && -n "$sdk_dir" ]]; then
  export ANDROID_NDK_HOME="$sdk_dir/ndk/$ndk_version"
fi

if [[ -z "${ANDROID_NDK_HOME:-}" || ! -f "$ANDROID_NDK_HOME/source.properties" ]]; then
  echo "找不到 Android NDK ${ndk_version}，请设置 ANDROID_NDK_HOME 或安装到 Android SDK 目录。" >&2
  exit 1
fi
if ! cargo ndk --version >/dev/null 2>&1; then
  echo '请先执行 cargo install cargo-ndk --version 4.1.2 --locked。' >&2
  exit 1
fi

cd "$project_dir/rust"
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-C link-arg=-Wl,-z,max-page-size=16384"
cargo ndk --platform 26 \
  -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o "$project_dir/app/src/main/jniLibs" \
  build --locked --release

for abi in arm64-v8a armeabi-v7a x86_64; do
  if [[ ! -s "$project_dir/app/src/main/jniLibs/$abi/libzv_android_jni.so" ]]; then
    echo "缺少 $abi 的 JNI 动态库。" >&2
    exit 1
  fi
done
