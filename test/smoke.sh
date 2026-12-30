#!/bin/bash
# Is this a working vyfocus? Loads the page, sends a config and reads it again.
#
#   test/smoke.sh http://127.0.0.1:8080 <token>
set -euo pipefail
cd "$(dirname "$0")/.."
url=$1 token=$2

for _ in $(seq 20); do curl -sf "$url/healthz" >/dev/null && break; sleep 1; done
curl -sSf "$url/" | grep -c '<div id="root">' >/dev/null
curl -sSf -H "Authorization: Bearer $token" --data-binary @examples/home.set "$url/api/config/smoke" >/dev/null
version=$(curl -sSf "$url/api/routers" | python3 -c 'import json, sys; print(json.load(sys.stdin)["routers"][0]["versions"][0]["id"])')
curl -sSf "$url/api/routers/smoke/versions/$version" | python3 -c 'import json, sys; assert json.load(sys.stdin)["zones"]'
echo "$url works"
