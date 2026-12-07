#!/usr/bin/env bash
set -euo pipefail

# SENTINEL Terminal UI Demo Script
# Record with: asciinema rec docs/ui/demo.cast -c "bash docs/ui/demo.sh"

./sentinel --help
./sentinel status
./sentinel analyze apps/api/app/tests/fixtures/phishing-like.eml
./sentinel analyze apps/api/app/tests/fixtures/attachment-risk.eml --full
./sentinel list --limit 5
./sentinel doctor
