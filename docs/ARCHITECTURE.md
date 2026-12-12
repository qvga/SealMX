# Experimental boundaries

See [the deployed pilot](PILOT.md) for the current mail.example.test implementation, operating limits and verification. The original feasibility notes below describe the separate probes.

## Original feasibility checkpoint

The target is one native process with SMTP and HTTP listeners sharing a filesystem mailbox. The owner browser handles all mailbox decryption, MIME processing, search and encrypted client state. See the [threat model](THREAT-MODEL.md).

The native experiment drives Moonmail directly over loopback TCP and upgraded TLS. It holds a fixed message and partial envelope in memory, creates a two-member TAR, compresses at level 3, then seals to two X25519 recipients. A synchronous C function writes ciphertext using exclusive creation, file fsync, checked close, Linux no-replace rename and directory fsync. The SMTP state machine receives acceptance only after this sequence returns success. The separate HTTP mode tests concurrent connections and cancellation.

The browser experiment reads an independent reference fixture. JavaScript bridges credentials, Web Crypto and Typage. MoonBit Wasm-GC checks the compressed input size, limits decompression, and validates two exact test members. The tiny byte-at-a-time bridge is experimental. Playwright intercepts localhost requests and invokes a development verifier. There is no persistent account or application session. The two experiments do not share a live mailbox.
