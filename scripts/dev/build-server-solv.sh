#!/bin/sh
# Build the server-only native dependency against the same headers used by the worker.
set -eu
prefix=${1:?absolute installation prefix required}
case "$prefix" in /*) ;; *) exit 2;; esac
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
archive="$build/libsolv.tar.gz"
curl -fsSL --retry 3 https://codeload.github.com/openSUSE/libsolv/tar.gz/refs/tags/0.7.24 -o "$archive"
echo "62743265222a729c7fe94c40f7b90ccc1ac5568f5ee6df46884e7ce3c16c78c7  $archive" | sha256sum -c -
tar -xzf "$archive" -C "$build"
mkdir -p "$prefix/lib"
for name in libexpat.a libz.a; do
    lib=$("${CC:-cc}" -print-file-name="$name")
    test -f "$lib"
    cp "$lib" "$prefix/lib/$name"
done
cmake -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -S "$build/libsolv-0.7.24" -B "$build/build" -DCMAKE_INSTALL_PREFIX="$prefix" \
    -DCMAKE_INSTALL_LIBDIR=lib -DENABLE_STATIC=ON -DDISABLE_SHARED=ON -DENABLE_RPMMD=ON \
    -DENABLE_COMPLEX_DEPS=ON -DCMAKE_BUILD_TYPE=Release
cmake --build "$build/build" -j 4
cmake --install "$build/build"
