# SealMX

Receive-only email with encryption at ingress and local browser decryption.

The owner-approved [mail.example.test pilot](docs/PILOT.md) is in `pilot/`. It uses a Go backend and MoonBit Wasm-GC archive reader. The public website runs behind Caddy. External SMTP delivery still requires independent confirmation.

The separate `native/`, `browser/` and `tests/` packages are **feasibility experiments only**. Never expose their listeners or use these fixtures for real mail. The native probe accepts one fixed transaction and exits. The Chrome harness uses a disposable browser profile.

With the prerequisites in [Testing](docs/TESTING.md), run

```sh
npm ci
tests/run.sh
```

For an interactive test with two security keys, run `node tests/browser.mjs --physical` after the build. Approve only the disposable localhost credential prompts. The test requests non-discoverable credentials. Authenticator behavior varies.

See [status](docs/IMPLEMENTATION-STATUS.md), [evidence](docs/FEASIBILITY.md), [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT-MODEL.md) and [original specification](docs/SPECIFICATION.md).
