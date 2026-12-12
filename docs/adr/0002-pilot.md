# 0002 · Single-domain pilot

The owner approved an exception to the production backend language on 2026-12-12. The pilot uses Go 1.26.8, go-smtp, standard TLS, filippo.io/age, klauspost/compress and go-webauthn. A single statically linked binary serves HTTP and SMTP. No development verifier or Node runtime runs on the VM. The original MoonBit probes stay isolated.

The user chose catch-all delivery for one configured domain and fresh local mailbox and recovery identities. The initial single-credential format has since been extended to multiple PRF credentials. A separate offline recovery recipient can decrypt archives even when that credential is unavailable. The owner must safeguard both identity files. Public-key encryption alone cannot establish sender authenticity.

An independent age and Zstandard decoder read the SMTP test archive correctly while the Moonzip Wasm decoder produced invalid envelope JSON. The browser now preflights a single checksum-free bounded Zstandard frame, uses fzstd streaming and checks USTAR headers, offsets and checksums before MoonBit Wasm extraction. Age authenticates the compressed bytes. PostalMime runs in a disposable worker. Only plain text enters the DOM. No third-party assets are loaded.
