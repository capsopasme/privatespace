#!/usr/bin/env bash
# Linux counterpart of build_module.ps1, used by GitHub Actions.
# Needs ANDROID_HOME with ndk;28.2.13676358, build-tools;36.1.0 and platforms;android-36.
set -euo pipefail

root="$(cd "$(dirname "$0")" && pwd)"
sdk="${ANDROID_HOME:?ANDROID_HOME is not set}"
ndk="$sdk/ndk/28.2.13676358"
tools="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
android_jar="$sdk/platforms/android-36/android.jar"
d8="$sdk/build-tools/36.1.0/d8"
out="$root/build/linux"
bin_dir="$root/module/bin"
zygisk_dir="$root/module/zygisk"

rm -rf "$out"
mkdir -p "$out/cls" "$out/dex" "$bin_dir" "$zygisk_dir"

echo "==> privtool.dex"
javac --release 17 -cp "$android_jar" -d "$out/cls" "$root/privtool/PrivTool.java"
"$d8" --min-api 31 --output "$out/dex" "$out"/cls/*.class
cp "$out/dex/classes.dex" "$bin_dir/privtool.dex"

for abi in arm64-v8a armeabi-v7a; do
  echo "==> native $abi"
  cmake -S "$root" -B "$out/$abi" -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="$ndk/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI="$abi" -DANDROID_PLATFORM=android-31 -DCMAKE_BUILD_TYPE=Release > /dev/null
  cmake --build "$out/$abi"
  "$tools/llvm-strip" --strip-all -o "$zygisk_dir/$abi.so" "$out/$abi/libprivspace.so"

  headers="$("$tools/llvm-readelf" -lW "$zygisk_dir/$abi.so")"
  if grep -qw TLS <<< "$headers"; then
    echo "$abi.so has a PT_TLS segment, which is unsafe for Zygisk" >&2
    exit 1
  fi
  if grep -w LOAD <<< "$headers" | grep -vq 0x4000; then
    echo "$abi.so is not aligned for 16 KB pages" >&2
    exit 1
  fi
done
for name in privctl privwatch; do
  "$tools/llvm-strip" --strip-all -o "$bin_dir/$name" "$out/arm64-v8a/$name"
done

python3 "$root/tools/package_module.py" "$root/module" "$root/dist"
