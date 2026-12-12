#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
moon build pilot/reader --target wasm-gc --release
cp _build/wasm-gc/release/build/pilot/reader/reader.wasm pilot/web/
for name in client:bundle worker:worker; do
 node_modules/.bin/esbuild "pilot/src/${name%:*}.js" --bundle --minify --outfile="pilot/web/${name#*:}.js"
done
rm -f pilot/web/source.tar.gz
python3 pilot/notices.py
cd pilot
CGO_ENABLED=0 go build -trimpath -o sealmx .
