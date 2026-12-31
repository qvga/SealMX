# Feasibility evidence · 2026-12-12

See [reproduction](TESTING.md) and [decisions](adr/0001-feasibility.md). Tests used Linux x86-64, MoonBit 0.1.20261126 (ccd306a), moonc v1.0.0-rc1+3c0520448, async 0.22.11, Moonmail 0.2.2, Moonseal 0.2.2, Moonseed 0.2.2, Mooncrypt 0.5.3 and Moonzip 0.5.0. Reference tools were age 1.2.1, Zstandard 1.5.7 and OpenSSL CLI 4.1.0. Chrome 159.0.8154.58 ran Wasm-GC. Node 24.22.1 hosted Playwright Core 1.66.0, esbuild 0.28.2, age-encryption 0.3.1 and SimpleWebAuthn server 14.2.0. Direct dependencies are recorded in moon.mod and package.json. Compiler version is documented, not automatically installed.

The probes were repeated on 2026-12-31 with Moonmail 0.5.1, Moonseal 0.4.1, Moonseed 0.4.0, Moonzip 0.9.1, Mooncrypt 0.9.1, Playwright Core 1.66.1, age-encryption 0.4.0 and SimpleWebAuthn server 14.2.1. The results below still hold. Moonzip now names the oversize error Exceeded. Version 0.9.1 still computes CRC32 for the Zstandard content checksum, at line 243 of src/zstd/zstd.mbt.

## A · Native

The loopback HTTP listener served 16 requests with eight client workers and exited after timed cancellation. The native SMTP fixture performed TLS, file reads for certificates and ciphertext writes. A local strace of the native sealing path observed Linux getrandom calls. Moonseed system delegates to core env.rand and fails if unavailable. The Linux durability adapter handles short writes, exclusive publication and directory synchronization. Process termination and injected errors passed. Signal-driven drain, power loss, real quota exhaustion and the 1 GB budget remain untested. The owner waived the ARM64 run.

## B · Browser

Chrome fetched a binary fixture through intercepted requests and rendered a status via a Wasm host import. Wasm checked the 64 KiB compressed input ceiling, 32 KiB decompression limit and fixture contents. The oversize test returned TooBig. The harness rejected truncated input. A worker was unnecessary at this size. No general hostile-mail parser or worker benchmark exists yet.

Moonzip 0.5.0 rejects a valid checksummed reference frame. Its src/zstd/zstd.mbt line 244 computes CRC32 where [RFC 8878 §3.1.1](https://www.rfc-editor.org/rfc/rfc8878.html#section-3.1.1) requires the low 32 bits of XXH64. The reference decoder accepts the same bytes. The browser test distinguishes this rejection from other errors. Checksum-free frames inside authenticated age pass. Never suppress validation on a frame declaring a checksum.

## C · Encryption

Both independent age identities decrypted the Moonseal output. Reference Zstandard and Python TAR recovered the dot-unstuffed non-UTF-8 message and the tested envelope subset. Typage opened an independent CLI fixture. Both directions rejected wrong keys, final-byte corruption and truncation. Additional CLI-to-browser fixtures at 65535, 65536, 65537, 131072 and 131073 bytes passed. Removing one or seventeen trailing bytes failed in each case. Browser code uses crypto.getRandomValues for salts and IVs. Typage uses Noble randomBytes for file keys and nonces. Installed Noble code requires global crypto.getRandomValues. Review side channels before release.

No independent audit was established for Moonseal or its transitive cryptography. No clean bill of health follows from interoperability. npm audit returned zero findings for the lockfile. The [age advisory list](https://github.com/FiloSottile/age/security) includes GHSA-32gq-x56h-299c involving plugins. The CLI harness uses only locally generated X25519 keys. Production must never invoke plugins based on sender input. A full history and vulnerability assessment is pending.

## D · SMTP

Python smtplib verified a disposable certificate and upgraded with STARTTLS. Moonmail delivered one sender, two recipients and exact raw DATA. The test asserts an empty outgoing queue before commit. The client saw 250 on success, 451 for all four injected failures and a no-replace collision, and disconnects at all five crash points. Directory sync failure leaves a potentially delivered file. The asynchronous server TLS entry point is explicitly marked internal for testing. This testing-only entry point is excluded from the pilot.

## E and F · WebAuthn

Two virtual USB authenticators independently recovered the same mailbox after reload. A third without PRF was refused. SimpleWebAuthn verified registration and assertion, including required user verification, expected challenge, origin and RP ID. Wrong origin, RP ID and challenge were rejected. The harness expires challenges after 120 seconds. Only the development harness uses Node. The later pilot uses go-webauthn. The [pilot wrap](SECURITY.md) is distinct from this experimental format.

## Research references

[MoonBit fullstack tutorial](https://docs.moonbitlang.com/en/stable/tutorial/fullstack-one-project.html), [Mooncakes skills](https://mooncakes.io/skills), [Moonmail](https://mooncakes.io/docs/moonbitstack/moonmail), [Moonseal](https://mooncakes.io/docs/moonbitstack/moonseal), [Moonzip](https://mooncakes.io/docs/moonbitstack/moonzip), [Typage and age-plugin-fido2prf](https://github.com/FiloSottile/typage), [passkey encryption](https://words.filippo.io/passkey-encryption/), [SimpleWebAuthn](https://simplewebauthn.dev/docs/packages/server) and [webauthn-rs](https://github.com/kanidm/webauthn-rs). Installed source and executable checks determined the results above.

### Physical run

The owner confirmed using two different physical YubiKeys. Chrome reached the completion heading after both credentials recovered identical public recipients and decrypted test messages across reloads. The original harness then exited with an assertion failure because the verifier held three registration records while the check expected exactly two. The reason for the extra registration is unknown. A corrected check validates the two selected IDs and their assertion counts, then discards unrelated provisional records. A virtual interrupted-enrollment regression passed. The corrected harness has not been rerun on physical keys. No model, firmware, attestation or other browser compatibility is inferred.
