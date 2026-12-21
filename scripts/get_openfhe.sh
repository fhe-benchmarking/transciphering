#!/usr/bin/env bash

# Copyright (c) 2025 HomomorphicEncryption.org
# All rights reserved.
#
# This software is licensed under the terms of the Apache v2 License.
# See the LICENSE.md file for details.

# ----------------------------------------------------------------------
# Build OpenFHE (CPU backend) at a fixed commit and install to
#   third_party/openfhe
# Reruns only if OpenFHEConfig.cmake is missing or the installed commit
# stamp does not match TAG.
#   ./scripts/get_openfhe.sh          # build once, skip if present
#   ./scripts/get_openfhe.sh --force  # wipe & rebuild even if present

set -euo pipefail

# -------- configurable -------------------------------------------------
# Pinned OpenFHE commit (includes HEORG24_* [BCC+24] 128-bit security levels)
TAG="247c6913718fa9f86660151d9cdfdd6fc8007bcf"
ROOT_DIR="$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )/.." &> /dev/null && pwd )"
SRC_DIR="$ROOT_DIR/third_party/openfhe-src"
INSTALL_DIR="$ROOT_DIR/third_party/openfhe"
STAMP_FILE="$INSTALL_DIR/.openfhe_commit"
NPROC=$(nproc 2>/dev/null || sysctl -n hw.ncpu || echo 4)
# ----------------------------------------------------------------------

FORCE=0
[[ ${1:-} == "--force" ]] && FORCE=1

if [[ $FORCE -eq 0 \
      && -f "$INSTALL_DIR/lib/OpenFHE/OpenFHEConfig.cmake" \
      && -f "$STAMP_FILE" \
      && "$(cat "$STAMP_FILE")" == "$TAG" ]]; then
    echo "[get_openfhe] Found OpenFHE ($TAG) at $INSTALL_DIR (use --force to rebuild)."
    exit 0
fi

mkdir -p "$ROOT_DIR/third_party"
OPENFHE_URL="https://github.com/openfheorg/openfhe-development.git"
if [[ -d "$SRC_DIR/.git" ]]; then
    echo "[get_openfhe] Updating existing clone in $SRC_DIR"
else
    echo "[get_openfhe] Cloning OpenFHE $TAG"
    git init -q "$SRC_DIR"
fi
if git -C "$SRC_DIR" remote get-url origin >/dev/null 2>&1; then
    git -C "$SRC_DIR" remote set-url origin "$OPENFHE_URL"
else
    git -C "$SRC_DIR" remote add origin "$OPENFHE_URL"
fi
git -C "$SRC_DIR" fetch -q --depth 1 origin "$TAG"
git -C "$SRC_DIR" checkout -q FETCH_HEAD

# Always rebuild cleanly once past the stamp check (handles both --force and TAG bumps)
if [[ -d "$INSTALL_DIR" || -d "$SRC_DIR/build" ]]; then
    echo "[get_openfhe] Cleaning previous build/install directories ($INSTALL_DIR, $SRC_DIR/build)"
    rm -rf "$INSTALL_DIR" "$SRC_DIR/build"
fi

echo "[get_openfhe] Configuring CMake..."
cmake -S "$SRC_DIR" -B "$SRC_DIR/build" \
      -DCMAKE_INSTALL_PREFIX="$INSTALL_DIR" \
      -DCMAKE_INSTALL_LIBDIR=lib \
      -DBUILD_UNITTESTS=OFF \
      -DBUILD_EXAMPLES=OFF \
      -DBUILD_BENCHMARKS=OFF \
      -DBUILD_EXTRAS=OFF \
      -DWITH_OPENMP=ON \
      -DWITH_NTL=OFF \
      -DCMAKE_BUILD_TYPE=Release

echo "[get_openfhe] Building with $NPROC jobs..."
cmake --build "$SRC_DIR/build" -j"$NPROC"

echo "[get_openfhe] Installing to $INSTALL_DIR"
cmake --install "$SRC_DIR/build"

printf '%s\n' "$TAG" > "$STAMP_FILE"
echo "[get_openfhe] Done ($TAG)."
