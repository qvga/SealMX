#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
base=$PWD
export SEALMX_DOMAIN=mail.example.test
go vet ./...
go test ./...
node format.test.mjs
dir=$(mktemp -d)
trap 'if [[ -n ${pid:-} ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi; rm -rf "$dir"' EXIT
cd "$dir"
mkdir tls
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=mail.example.test -addext subjectAltName=DNS:mail.example.test -keyout tls/key.pem -out tls/cert.pem 2>/dev/null
for key in mailbox recovery; do age-keygen -o "$key" 2>/dev/null; done
export MAILBOX=$(age-keygen -y mailbox) RECOVERY=$(age-keygen -y recovery)
export SMTP_ADDR=127.0.0.1:2525
start(){
 "$base/sealmx" &
 pid=$!
 for i in {1..50}; do kill -0 "$pid"; if curl -sf -H 'Host: mail.example.test' http://127.0.0.1:8080/ >/dev/null; then return; fi; sleep .1; done
 exit 1
}
start
python3 "$base/smtp_test.py"
kill "$pid";wait "$pid";pid=
SEALMX_TEST_BINARY="$base/sealmx" node "$base/test.mjs"
start
test -s owner.json
python3 "$base/load.py" "$pid"
test "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: mail.example.test' -H 'Origin: https://mail.example.test' -H 'Content-Type: application/json' -X POST http://127.0.0.1:8080/api/messages)" = 403
