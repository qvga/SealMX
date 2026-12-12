# SealMX

Self-hosted, receive-only mail for one owner. SealMX encrypts incoming messages to two age recipients before acknowledging delivery. The browser unlocks the mailbox with a PRF-capable security key. It decrypts messages, parses MIME and searches previews locally.

The [pilot](docs/PILOT.md) uses Go for SMTP, TLS, WebAuthn and filesystem storage. A MoonBit Wasm-GC reader and JavaScript worker handle archives in the browser. Node is only needed during development. The separate MoonBit experiments are documented in [Feasibility](docs/FEASIBILITY.md).

**Pilot software.** Review [security boundaries](docs/SECURITY.md) and [limitations](docs/IMPLEMENTATION-STATUS.md) before accepting mail. There is no sending, relay, IMAP or password login.

## Build and test

Install the [prerequisites](docs/TESTING.md), then run from the project root

```sh
npm ci
pilot/build.sh
pilot/test.sh
tests/run.sh
```

[Deploy](docs/DEPLOYMENT.md) · [Use the inbox](docs/PILOT.md) · [Recover mail](docs/RECOVERY.md) · [Architecture](docs/ARCHITECTURE.md) · [Contribute](CONTRIBUTING.md) · [Report a vulnerability](SECURITY.md)

## License

Copyright 2026 SealMX contributors. Original SealMX code is licensed under the [GNU Affero General Public License, version 3 only](LICENSE), SPDX identifier AGPL-3.0-only. The pilot offers its matching source at /source.tar.gz and its [third-party license notices](THIRD_PARTY.md) at /notices.txt. Keep these links available in network deployments and include changes and build instructions in the source offer.
