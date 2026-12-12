# SealMX

Receive-only email with encryption at ingress and local browser decryption.

This checkout contains **feasibility experiments only**. Never expose the listeners or use these fixtures for real mail. The native executable accepts one fixed test transaction and exits. The Chrome harness uses a disposable browser profile.

With the prerequisites in [Testing](docs/TESTING.md), run

```sh
npm ci
tests/run.sh
```

For an interactive test with two security keys, run `node tests/browser.mjs --physical` after the build. Approve only the disposable localhost credential prompts. The test requests non-discoverable credentials. Authenticator behavior varies.

See [status](docs/IMPLEMENTATION-STATUS.md), [evidence](docs/FEASIBILITY.md), [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT-MODEL.md) and [original specification](docs/SPECIFICATION.md).
