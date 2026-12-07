#!/usr/bin/env bash
# pr-review-gate のテスト入口。CI からも単体でも同じものを回す。
set -euo pipefail

cd "$(dirname "$0")/.."
exec cargo test --locked -p pr-review-gate "$@"
