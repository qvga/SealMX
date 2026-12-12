#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
moon check --target native native
moon check --target wasm-gc browser
moon build native --target native
moon build browser --target wasm-gc
cc -std=c11 -Wall -Wextra -Werror -fsyntax-only native/commit.c
timeout 45 python3 tests/native.py
timeout 60 node tests/browser.mjs
