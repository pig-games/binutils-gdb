#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build just the host assembler. Never run make install.
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "usage: $0 NEW_BUILD_DIR [OPFORGE_CHECKOUT]" >&2
    exit 2
fi
src=$(cd "$(dirname "$0")/.." && pwd)
mkdir "$1"
out=$(cd "$1" && pwd)
opforge=--without-opforge
if [ "$#" = 2 ]; then
    root=$(cd "$2" && pwd)
    # Use the archive explicitly even if a shared library is present.
    log="$out/opforge-build.log"
    if ! CARGO_TARGET_DIR="$out/rust" make -C "$root" build-ffi-static >"$log" 2>&1; then
        cat "$log" >&2
        exit 1
    fi
    sdk="$out/opforge"
    mkdir "$sdk"
    cp "$root/crates/opforge-ffi/opforge.h" "$out/rust/release-ffi/libopforge.a" "$sdk/"
    sed -n 's/^.*native-static-libs: //p' "$log" | tail -1 > "$sdk/native-static-libs"
    opforge="--with-opforge=$sdk"
fi
cd "$out"
# This fork's Amiga BFD passes bfd_size_type* where the API takes unsigned long*.
# Newer Clang and GCC treat that pre-existing warning as an error.
case $(uname -s) in
    Darwin|Linux)
        CFLAGS="${CFLAGS:--O2} -Wno-error=incompatible-pointer-types"
        export CFLAGS
        ;;
esac
"$src/configure" --prefix="$out/stage" --target=m68k-amigaos "$opforge" \
    --disable-nls --disable-werror --disable-gdb --disable-sim --disable-gprof \
    --disable-ld --disable-binutils --disable-gold --disable-plugins --with-system-zlib
make -j"${JOBS:-4}" MAKEINFO=true all-gas
mkdir bin
cp gas/as-new bin/as
bin/as --version
