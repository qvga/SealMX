# Test the pilot and probes

Use Linux x86-64, Go 1.26.12, MoonBit 0.1.20261126 with moonc v1.0.0-rc1+3c0520448, a C compiler, CMake, musl-tools, Rust and Cargo (tested with Rust 1.100.1, rust-docs and x86_64-unknown-linux-musl), OpenSSL, age and age-keygen, Zstandard CLI, Python 3, Node 24, npm and Chrome. Set CHROME to override /usr/bin/google-chrome. Use the standard ~/.moon installation or set MOON_HOME. Run without Python optimization. Reserve loopback ports 2525 and 8080 for the disposable test service.

```sh
rustup target add x86_64-unknown-linux-musl
rustup component add rust-docs
moon version --all
moon update
npm ci
pilot/build.sh
pilot/test.sh
tests/run.sh
npm audit
```

The build produces the static pilot/sealmx-verify helper and pilot/sealmx with a Wasm-GC reader, bundled scripts, a GitHub source link and upstream notices. The pilot suite runs Go static checks and tests, generates temporary TLS and age keys, and exercises SMTP, archive recovery and a local HTTPS browser harness. It uses the reserved mail.example.test domain. Never point it at a live mailbox.

The verifier test generates an ephemeral Ed25519 key and a signed, ARC-sealed message. A loopback DNS fixture supplies SPF, DKIM and DMARC records. The test changes the message and peer IP and checks the negative results. SMTP integration uses reserved test domains and the system resolver.

The browser test converts disposable state to the legacy format, restarts the server and unlocks with that credential. It adds two virtual security keys and tests three independent unlocks, unsupported PRF, rename and removal. It also checks stale setup, message reading, source downloads, attachments, lock cleanup and permanent deletion with a fresh assertion. It empties Trash after a cancelled and an approved verification, and uses a simulated clock to check that activity postpones the saved auto-lock. The load probe holds five near-limit SMTP uploads open and checks peak resident memory against the service budget. The tests do not attest physical hardware or establish production security. Use an isolated test deployment for physical multi-key acceptance.

## Historical feasibility probes

tests/run.sh checks both targets, compiles, checks C warnings, and runs two harnesses. Expect an internal TLS warning and a diagnostic for valid checksummed Zstandard input. The latter remains visible even when the remaining experiments pass. The native harness creates a temporary directory, disposable TLS and age keys, and loopback ports. Fault numbers 1–4 simulate write, file sync, rename and directory sync failures. Case 5 collides with an existing file. Cases 6–10 exit mid-write, before file sync, before rename, after rename and after directory sync. These exits leave the kernel running.

The browser harness runs without a listening HTTP server. Playwright fulfills localhost requests. It uses reference age and Zstandard, an independent TAR writer, Chrome virtual CTAP2 authenticators, and a development verifier. It also checks the actual extension outputs against captured requests in hex, base64 and unpadded base64url. Missing PRF must prevent enrollment.

## Two physical keys

Run `node tests/browser.mjs --physical` after the build. Chrome opens a disposable profile for up to 15 minutes. Follow the prompts with one key inserted at a time. Register key 1, register key 2, then unlock independently with each after reload. Approve both registration and assertion when requested. A failed or interrupted run has no recovery. Close the test and restart. Only the virtual harness instruments PRF outputs. Never send a PIN to the test page or developer.

Do not run the native executable in a real data directory. It uses fixed filenames. No load or production security conclusions follow from these checks.
