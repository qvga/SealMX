#!/bin/bash
# Temporary security rebuild until a patched package is available.
set -euo pipefail
cd "$(dirname "$0")"
export GOTOOLCHAIN=go1.27.5 CGO_ENABLED=0
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
go mod download -json github.com/caddyserver/caddy/v2@v2.11.9 > "$work/module.json"
src=$(python3 - "$work/module.json" <<'PY'
import json, sys
module = json.load(open(sys.argv[1]))
if module["Sum"] != "h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE=":
    sys.exit("Unexpected Caddy module checksum")
print(module["Dir"])
PY
)
cp -R "$src" "$work/src"
chmod -R u+w "$work/src"
cp caddy.mod "$work/src/go.mod"
cp caddy.sum "$work/src/go.sum"
out=$PWD/caddy
cd "$work/src"
go mod verify
go build -mod=readonly -trimpath -ldflags '-X github.com/caddyserver/caddy/v2.CustomVersion=v2.11.9+sealmx.1' -o "$out" ./cmd/caddy
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 -mode=binary "$out"
