# 0001 · Keep experimental dependencies behind boundaries

Accepted for feasibility only, 2026-12-12.

* Use MoonBit native and Wasm-GC from one module. A small Linux C adapter makes the durability sequence explicit and provides fault points. Synchronous fsync can stall the event loop and must be isolated under load.
* Moonmail exposes final DATA control. Async TLS server support raises an internal-testing warning. Evaluate a supported OpenSSL adapter before public use.
* Moonseal plus Moonseed passed the fixed X25519 case. Require a cryptographic review or an established age implementation before relying on it. Do not select Moonzip for arbitrary Zstandard input until checksum handling is corrected or replaced.
* Typage handles browser age. The FIDO2 PRF plugin ecosystem merits an interoperability test. For this experiment the native credential API permits signature verification and PRF evaluation on one assertion with explicit wire serialization. The custom envelope uses standard Web Crypto operations and has no plugin compatibility claim.
* SimpleWebAuthn verifies the development ceremonies. Node cannot be the deployed verifier. Evaluate a narrow webauthn-rs integration, including opaque ceremony state and credential persistence. No handwritten verification.
