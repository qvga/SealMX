# SealMX

Self-hosted, receive-only mail for one owner. SealMX encrypts incoming messages to one or more age recipients before acknowledging delivery. The browser unlocks the mailbox with a PRF-capable security key. It decrypts messages, parses MIME and searches previews locally.

The [pilot](docs/PILOT.md) uses Go for SMTP, TLS, WebAuthn and filesystem storage. A local Rust helper checks DKIM, SPF, DMARC and ARC at receipt. See [message tags](docs/MESSAGE-TAGS.md). A MoonBit Wasm-GC reader and JavaScript worker handle archives in the browser. Node is only needed during development. The separate MoonBit experiments are documented in [Feasibility](docs/FEASIBILITY.md).

**Pilot software.** Review [security boundaries](docs/SECURITY.md) and [limitations](docs/IMPLEMENTATION-STATUS.md) before accepting mail. There is no sending, relay, IMAP or password login.

## Screenshots

Screenshots use a disposable mailbox, generated test keys and synthetic messages at mail.example.test.

![Desktop inbox with folders, local preview search and a decrypted message](docs/screenshots/mail-1440.png)

<details>
<summary>Mobile reader and security-key unlock</summary>

<p><img src="docs/screenshots/mail-390.png" width="300" alt="Mobile message reader with delivery tags and attachment download"></p>

![Locked mailbox prompting for a security key](docs/screenshots/gate.png)

</details>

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

Copyright 2026 SealMX contributors. Original SealMX code is licensed under the [Apache License, Version 2.0](LICENSE), SPDX identifier Apache-2.0. The pilot links to its source on GitHub from Settings and serves [third-party license notices](THIRD_PARTY.md) at /notices.txt. See [Deployment](docs/DEPLOYMENT.md) for source links in modified deployments.
