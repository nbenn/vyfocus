#!/bin/bash
# Build vyfocus.pyz: one file with everything except `vyfocus serve`, needs only python3.
#
# Usage: bash scripts/build.sh [output]

set -euo pipefail
cd "$(dirname "$0")/.."

OUTPUT="${1:-vyfocus.pyz}"
STAGING=$(mktemp -d)
trap 'rm -rf "$STAGING"' EXIT

(cd frontend && npm ci --silent --no-audit --no-fund && npm run build --silent)
cp -r vyfocus "$STAGING/vyfocus"
cp LICENSE "$STAGING/"
cp vyfocus/__main__.py "$STAGING/__main__.py"
find "$STAGING" -type d -name __pycache__ -prune -exec rm -rf {} +

python3 -m zipapp "$STAGING" --output "$OUTPUT" --python '/usr/bin/env python3' --compress
echo "Built $OUTPUT ($(du -sh "$OUTPUT" | cut -f1))"
