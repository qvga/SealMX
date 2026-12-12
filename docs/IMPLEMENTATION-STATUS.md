# Implementation status · 2026-12-12

See [the deployed pilot](PILOT.md) for the current mail.example.test implementation, operating limits and verification. The original feasibility notes below describe the separate probes.

## Original feasibility checkpoint

**Feasibility checkpoint, release blocked.** The supplied specification ends mid-sentence after “Do not overwrite existing”. It is preserved unchanged. The owner waived the real ARM64 run.

| Experiment | Demonstrated | Remaining |
|---|---|---|
| A | x86-64 loopback HTTP concurrency, timed shutdown, TLS and Linux storage | Signal drain, system resource budget and power failure testing |
| B | Wasm-GC archive fixture in Chrome | Standards-compliant Zstandard checksums, hostile input coverage and client resource bounds |
| C | Two X25519 recipients and independent age implementations | Library security assessment and full backend matrix |
| D | Real STARTTLS exchange, envelope subset, DATA gating, failures and crashes | Supported production TLS, full envelope, protocol restrictions and load tests |
| E | Two virtual keys and user-confirmed two physical YubiKeys unlocked after reload | Physical run ended with a registration-count assertion after successful unlocks. Harness fix verified virtually only |
| F | Development verifier and negative origin tests | Production-native integration, persistent ownership and session lifecycle |

Next resolve the TLS, Zstandard, cryptographic assurance and native verifier decisions. Keep public listeners disabled. Production provisioning, mailbox storage and listing, authenticated API, MIME rendering, search and state synchronization, administration, recovery and deployment are unimplemented. See [evidence](FEASIBILITY.md) and [test procedure](TESTING.md).
