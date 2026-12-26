#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$HOME/.foundry/bin:$PATH"

COMMIT_SHA="$(git -C "$ROOT_DIR" rev-parse HEAD 2>/dev/null || echo "0000000000000000000000000000000000000000")"
SEED="0x${COMMIT_SHA:0:16}"

echo "Running commit-SHA-seeded Foundry fuzz and invariant suites (seed=$SEED, commit=$COMMIT_SHA)..."
cd "$ROOT_DIR/contracts"
forge test --fuzz-seed "$SEED" -vv
