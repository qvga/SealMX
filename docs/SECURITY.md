# Security limits

See [the deployed pilot](PILOT.md) for the current mail.example.test implementation, operating limits and verification. The original feasibility notes below describe the separate probes.

## Original feasibility checkpoint

Only synthetic data is supported. Never reuse the fixture identity. The physical experiment creates credentials for localhost in a temporary profile. Use test keys. No hardware attestation is requested. Enter PINs only into the native browser prompt. Closing the test deletes its browser context. Authenticator-side records may remain.

## Experimental wrapping format

Each provisional public credential ID indexes a local JSON record. Binary fields use unpadded base64url. The random 32-byte salt is both the stable WebAuthn PRF input and HKDF-SHA256 salt. The first PRF output is HKDF input material. Info is UTF-8 of `SealMX probe v1 identity`. The 256-bit result is a nonextractable AES-GCM key. A fresh 12-byte IV accompanies each wrap. AAD is UTF-8 of JSON.stringify applied to [1, location.origin, credential ID, age recipient]. Plaintext is the UTF-8 age identity. Web Crypto appends the 128-bit tag. The separately encrypted test message is age ciphertext.

Each assertion uses a fresh 32-byte challenge and required user verification. The local client explicitly selects response fields. It compares the recovered recipient and decrypts a test message after reload. Test records are provisional throughout. Activation, session expiry, server-side wrapped storage and a persistent replay cache remain unimplemented. Reload discards the original JS context. Strings and browser internals cannot be guaranteed to be erased. The virtual test instruments PRF outputs in test memory only.
