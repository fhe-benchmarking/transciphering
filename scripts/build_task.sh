#!/usr/bin/env bash

# Copyright (c) 2025 HomomorphicEncryption.org
# All rights reserved.
#
# This software is licensed under the terms of the Apache v2 License.
# See the LICENSE.md file for details.

set -euo pipefail

ROOT_DIR="$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )/.." &> /dev/null && pwd )"
SUBMISSION_DIR="${1:-$ROOT_DIR/submissions/aes}"
NPROC=$(nproc 2>/dev/null || sysctl -n hw.ncpu || echo 4)

if [[ ! -d "$SUBMISSION_DIR" ]]; then
    echo "Error: submission directory '$SUBMISSION_DIR' does not exist." >&2
    exit 1
fi

if [[ -f "$SUBMISSION_DIR/Cargo.toml" ]]; then
    if command -v rustc >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1; then
        echo "[build_task] Rust toolchain already installed."
    else
        echo "[build_task] Installing the Rust toolchain (non-interactive)..."
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
        export PATH="$HOME/.cargo/bin:$PATH"
    fi
    echo "[build_task] Building Rust submission in $SUBMISSION_DIR..."
    (cd "$SUBMISSION_DIR" && cargo build --release)
elif [[ -f "$SUBMISSION_DIR/CMakeLists.txt" ]]; then
    echo "[build_task] Ensuring OpenFHE is installed..."
    bash "$ROOT_DIR/scripts/get_openfhe.sh"
    echo "[build_task] Configuring CMake submission in $SUBMISSION_DIR..."
    cmake -S "$SUBMISSION_DIR" -B "$SUBMISSION_DIR/build" \
          -DCMAKE_PREFIX_PATH="$ROOT_DIR/third_party/openfhe" \
          -DOpenFHE_DIR="$ROOT_DIR/third_party/openfhe/lib/OpenFHE" \
          -DCMAKE_BUILD_TYPE=Release
    echo "[build_task] Building C++ submission with $NPROC jobs..."
    cmake --build "$SUBMISSION_DIR/build" -j"$NPROC"
else
    echo "Error: neither Cargo.toml nor CMakeLists.txt found in '$SUBMISSION_DIR'." >&2
    exit 1
fi
