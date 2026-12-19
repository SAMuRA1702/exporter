#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/node/bin:$PATH"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

tmp_state="$(mktemp -d)"
cleanup() {
  rm -rf "$tmp_state"
}
trap cleanup EXIT

echo "==> [1/7] cargo fmt --all -- --check"
cargo fmt --all -- --check

echo "==> [2/7] cargo clippy --workspace --all-targets -- -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> [3/7] cargo test --workspace"
cargo test --workspace

echo "==> [4/7] xmllint packaging/polkit/org.linmove.helper.policy"
if command -v xmllint >/dev/null 2>&1; then
  xmllint --noout packaging/polkit/org.linmove.helper.policy
  echo "Polkit policy XML is well-formed."
else
  echo "SKIP: xmllint not installed"
fi

echo "==> [5/7] npm test -- --run"
npm test -- --run

echo "==> [6/7] npm run build"
npm run build

echo "==> [7/7] Headless TTY smoke test (linmove rollback --list)"
if [[ ! -x target/debug/linmove ]]; then
  cargo build -p linmove
fi
smoke_output="$(env -u DISPLAY -u WAYLAND_DISPLAY XDG_STATE_HOME="$tmp_state" target/debug/linmove rollback --list)"
echo "$smoke_output"

echo "All LinMove verification checks passed."
