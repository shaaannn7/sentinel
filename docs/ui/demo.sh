#!/usr/bin/env bash
set -euo pipefail

# SENTINEL Terminal UI Demo Script
# Record with asciinema or vhs when available:
#   asciinema rec docs/ui/demo.cast -c "bash docs/ui/demo.sh"
#   vhs docs/ui/demo.tape

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

echo "=== 1. CLI Help & Health Check ==="
./sentinel --help
./sentinel doctor || true

echo ""
echo "=== 2. Status Posture ==="
./sentinel status

echo ""
echo "=== 3. Fixture Analysis (Verdict-First) ==="
./sentinel analyze apps/api/app/tests/fixtures/phishing-like.eml
./sentinel analyze apps/api/app/tests/fixtures/attachment-risk.eml --full
./sentinel analyze apps/api/app/tests/fixtures/benign.eml

echo ""
echo "=== 4. Recent Investigations ==="
./sentinel list -n 10
