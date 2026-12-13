#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
base=$PWD
export SEALMX_DOMAIN=mail.example.test
go vet ./...
go test ./...
node format.test.mjs
node evidence.test.mjs
cargo test --locked --release --manifest-path verifier/Cargo.toml
dir=$(mktemp -d)
trap 'if [[ -n ${pid:-} ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi; rm -rf "$dir"' EXIT
cd "$dir"
mkdir tls
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=mail.example.test -addext subjectAltName=DNS:mail.example.test -keyout tls/key.pem -out tls/cert.pem 2>/dev/null
for key in mailbox recovery additional; do age-keygen -o "$key" 2>/dev/null; done
export MAILBOX=$(age-keygen -y mailbox) RECOVERY=$(age-keygen -y recovery) ADDITIONAL_AGE_RECIPIENTS=
# The archive path must work with just the mailbox, as well as with more than
# two recipients. Every configured identity must independently decrypt it.
RECOVERY= ADDITIONAL_AGE_RECIPIENTS= "$base/sealmx" check > single.age
age -d -i mailbox single.age > single.tar.zst
if age -d -i recovery single.age >/dev/null 2>&1; then
 echo "Unexpected recovery access to single-recipient archive" >&2
 exit 1
fi
ADDITIONAL_AGE_RECIPIENTS="$(age-keygen -y additional) $MAILBOX" "$base/sealmx" check > multiple.age
for key in mailbox recovery additional; do
 age -d -i "$key" multiple.age | cmp - single.tar.zst
done
if MAILBOX= "$base/sealmx" check >/dev/null 2>&1; then
 echo "Missing mailbox recipient was accepted" >&2
 exit 1
fi
if ADDITIONAL_AGE_RECIPIENTS=invalid "$base/sealmx" check >/dev/null 2>&1; then
 echo "Invalid additional recipient was accepted" >&2
 exit 1
fi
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
export GOMEMLIMIT=140MiB GOMAXPROCS=2
start
test -s owner.json
python3 "$base/load.py" "$pid"
test "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: mail.example.test' -H 'Origin: https://mail.example.test' -H 'Content-Type: application/json' -X POST http://127.0.0.1:8080/api/messages)" = 403
