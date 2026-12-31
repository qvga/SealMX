# Implementation status

The active implementation is the single-owner Go, Rust and MoonBit [pilot](PILOT.md). The [original specification](SPECIFICATION.md) is a preserved design input and ends mid-sentence. The earlier experiments in native/, browser/ and tests/ are separate from the deployed program. See [decisions](adr/0002-pilot.md) for the approved language exception.

| Area | Implemented | Outstanding |
| --- | --- | --- |
| Ingress | One domain, catch-all or approved addresses, opportunistic STARTTLS, SMTP envelope, raw message preservation, durable age archives | Multiple domains, more abuse controls, full protocol matrix |
| Identity | Local provisioning, one or more archive recipients, multiple PRF credentials, rename and removal, configurable auto-lock | Guided recovery and key rotation, wider hardware and browser testing |
| Inbox | Plain text, attachment and archive downloads, source viewer, encrypted read/star/Trash state, emptying Trash, local preview search | Full-text indexing, large mailbox pagination, safe HTML rendering |
| Operations | Linux systemd, Caddy, public source offer, resource limits and fixture tests | Independent audit, power-loss and restore drills, sustained load tests, isolated frontend |

The verified deployment platform is Linux x86-64. ARM64 execution was waived. The operator confirmed external delivery and initial credential enrollment. Multi-key pilot coverage uses virtual authenticators. The two physical-key experiment used a different development harness. See [Testing](TESTING.md).

[Received-mail tags](MESSAGE-TAGS.md) show receipt-time authentication, TLS details, archive integrity and declared MIME protection. Previously stored messages are never rechecked.

[Optional Nostr notifications](PILOT.md#settings--nostr-notifications) use NIP-17 encrypted DMs with a server-generated sender. Fixture coverage includes a local TLS relay, recipient decryption and virtual security-key settings changes. Public relay interoperability remains unverified.
