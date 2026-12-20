#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NDK_ROOT="${ANDROID_NDK_ROOT:-${ANDROID_NDK_HOME:-${ANDROID_NDK:-}}}"
if [[ -z "${NDK_ROOT}" || ! -d "${NDK_ROOT}" ]]; then
  echo "Android NDK not found; set ANDROID_NDK_ROOT, ANDROID_NDK_HOME, or ANDROID_NDK" >&2
  exit 1
fi

case "$(uname -s)" in
  Linux) NDK_HOST_TAG=linux-x86_64 ;;
  Darwin) NDK_HOST_TAG=darwin-x86_64 ;;
  *) echo "Unsupported host for Android NDK: $(uname -s)" >&2; exit 1 ;;
esac
NDK_TOOLCHAIN_BIN="${NDK_ROOT}/toolchains/llvm/prebuilt/${NDK_HOST_TAG}/bin"

RUST_TARGETS=(aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android)
RUST_ABIS=(arm64-v8a armeabi-v7a x86 x86_64)
LINKERS=(aarch64-linux-android24-clang armv7a-linux-androideabi24-clang i686-linux-android24-clang x86_64-linux-android24-clang)

rustup target add "${RUST_TARGETS[@]}"
for index in "${!RUST_TARGETS[@]}"; do
  rust_target="${RUST_TARGETS[$index]}"
  abi="${RUST_ABIS[$index]}"
  linker="${LINKERS[$index]}"
  case "${rust_target}" in
    aarch64-linux-android) linker_var=CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER ;;
    armv7-linux-androideabi) linker_var=CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER ;;
    i686-linux-android) linker_var=CARGO_TARGET_I686_LINUX_ANDROID_LINKER ;;
    x86_64-linux-android) linker_var=CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER ;;
  esac
  env "${linker_var}=${NDK_TOOLCHAIN_BIN}/${linker}" \
    cargo build --manifest-path "${PROJECT_ROOT}/native/cml/rust/Cargo.toml" \
      --release --target "${rust_target}"
  output_dir="${PROJECT_ROOT}/native/cml/android/build/rustJniLibs/android/${abi}"
  mkdir -p "${output_dir}"
  cp "${PROJECT_ROOT}/native/cml/rust/target/${rust_target}/release/libreact_native_haskell_shelley.so" "${output_dir}/"
done
