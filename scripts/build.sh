#!/bin/bash
# Build the files of a release in dist/:
#
#   vyfocus-exporter.pyz   for the router
#   vyfocus.pyz            reports and comparisons, everything except `vyfocus serve`
#   vyfocus-*.whl          the Python package, with the web app
#
# The first two are single files that need only python3.

set -euo pipefail
cd "$(dirname "$0")/.."

STAGING=$(mktemp -d)
trap 'rm -rf "$STAGING"' EXIT
rm -rf dist
mkdir dist

# name, file to start with, files of the package...
pack() {
    local name=$1 start=$2 folder="$STAGING/$1"
    shift 2
    mkdir -p "$folder/vyfocus"
    (cd vyfocus && cp -r "$@" "$folder/vyfocus/")
    cp "$start" "$folder/__main__.py"
    cp LICENSE "$folder/"
    find "$folder" -type d -name __pycache__ -prune -exec rm -rf {} +
    python3 -m zipapp "$folder" --output "dist/$name.pyz" --python '/usr/bin/env python3' --compress
}

(cd frontend && npm ci --silent --no-audit --no-fund && npm run build --silent)
pack vyfocus-exporter vyfocus/exporter/__main__.py __init__.py config.py exporter
pack vyfocus vyfocus/__main__.py .
# From a copy: building leaves files behind
mkdir "$STAGING/wheel"
cp -r vyfocus pyproject.toml README.md LICENSE "$STAGING/wheel/"
python3 -m pip wheel -q --no-deps --disable-pip-version-check --wheel-dir dist "$STAGING/wheel"
ls -lh dist
