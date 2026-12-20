#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo package --locked --allow-dirty

deps="$(cargo tree --locked --edges normal,build,dev --prefix none | tail -n +2)"
if [ -n "$deps" ]; then
  echo "netsrs must not have external dependencies:" >&2
  echo "$deps" >&2
  exit 1
fi

if command -v cargo-audit >/dev/null 2>&1; then
  cargo audit
else
  echo "warning: cargo-audit is not installed; skipping RustSec audit." >&2
  echo "install it with: cargo install --locked cargo-audit" >&2
fi
