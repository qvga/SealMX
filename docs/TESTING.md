# Reproduce the probes

See [the deployed pilot](PILOT.md) for the current mail.example.test implementation, operating limits and verification. The original feasibility notes below describe the separate probes.

## Original feasibility checkpoint

Use Linux x86-64, MoonBit 0.1.20261126 with moonc v1.0.0-rc1+3c0520448, a C compiler, OpenSSL, age and age-keygen, Zstandard CLI, Python 3, Node 24, npm and Chrome. Use CHROME to override /usr/bin/google-chrome. Run without Python optimization so assertions execute. From the repository root run

```sh
moon version --all
moon update
npm ci
tests/run.sh
npm audit
```

The runner checks both targets, compiles, checks C warnings, and runs two harnesses. Expect an internal TLS warning and a diagnostic for valid checksummed Zstandard input. The latter remains visible even when the remaining experiments pass. The native harness creates a temporary directory, disposable TLS and age keys, and loopback ports. Fault numbers 1–4 simulate write, file sync, rename and directory sync failures. Case 5 collides with an existing file. Cases 6–10 exit mid-write, before file sync, before rename, after rename and after directory sync. These exits leave the kernel running.

The browser harness runs without a listening HTTP server. Playwright fulfills localhost requests. It uses reference age and Zstandard, an independent TAR writer, Chrome virtual CTAP2 authenticators, and a development verifier. It also checks the actual extension outputs against captured requests in hex, base64 and unpadded base64url. Missing PRF must prevent enrollment.

## Two physical keys

Run `node tests/browser.mjs --physical` after the build. Chrome opens a disposable profile for up to 15 minutes. Follow the prompts with one key inserted at a time. Register key 1, register key 2, then unlock independently with each after reload. Approve both registration and assertion when requested. A failed or interrupted run has no recovery. Close the test and restart. Only the virtual harness instruments PRF outputs. Never send a PIN to the test page or developer.

Do not run the native executable in a real data directory. It uses fixed filenames. No load or production security conclusions follow from these checks.
