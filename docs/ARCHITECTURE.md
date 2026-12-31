# Architecture

One unprivileged Go process serves SMTP and loopback HTTP. It starts a short-lived Rust verifier for each eligible message. The helper streams the original message on stdin, uses the system DNS resolver configuration and returns structured JSON over stdout. Caddy terminates browser HTTPS. The pilot embeds static assets, a source link and dependency notices. No production Node process or database is required.

1. go-smtp receives a transaction and validates the destination domain. A bounded DATA reader keeps original bytes in memory. The envelope records actual recipients, a nullable reverse path, delivery time, network and TLS properties, ID, size and SHA-256.
2. Go writes message.eml and envelope.json as USTAR members through Zstandard and age to a private staging file. Only ciphertext reaches staging. Each configured archive recipient can independently recover the same message.
3. Publication requires successful encoder closure, file sync, close, exclusive rename and directory sync. Failure returns a temporary error. A directory-sync failure may leave a visible archive and a retry may duplicate mail.
4. The owner authenticates using go-webauthn. An HTTP-only cookie grants temporary access to opaque archives and state. The browser selects the verified credential’s wrap and decrypts it locally. See [Security](SECURITY.md).
5. A disposable browser worker checks the compressed frame and USTAR layout, calls MoonBit Wasm-GC to extract members, validates the digest, and parses MIME using PostalMime. The reader uses text nodes. The server sees access patterns, sizes and timestamps.
6. Read, star and Trash flags share an age-encrypted snapshot with conditional updates. Permanent deletion checks the session, a fresh WebAuthn assertion for the selected archive or the listed Trash contents and the snapshot revision and synchronizes the directory.

See [deployment](DEPLOYMENT.md), [threat model](THREAT-MODEL.md) and the [historical experiments](FEASIBILITY.md).
