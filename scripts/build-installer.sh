#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
cargo build --release --workspace
cargo build --release --manifest-path installer/Cargo.toml --target-dir target
echo "Installer: target/release/HuskSetup.exe"
