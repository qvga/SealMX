# Security boundaries

Read the [threat model](THREAT-MODEL.md). First use requires proof of possession of the mailbox identity. The browser decrypts a server-generated random token, refreshed on restart, and returns only the token. Never use the recovery key for browser enrollment. An actively compromised server can serve altered JavaScript and capture secrets.

## Credential storage and authorization

The server stores a version 2 owner record with a public mailbox recipient and up to 16 credential slots. Each has a verified public credential, a wrapped copy of the same identity, a plaintext label and creation and last-use times. A legacy single credential is loaded as Original key. Its original creation time is unknown. Its wrap is preserved when a successful login writes the upgraded record.

A key change requires an open session and a new user-verified assertion by the current key. Each step consumes a one-use challenge or pending authorization with a three-minute upper bound. New credentials exclude existing IDs. Only the provisional new credential can sign its test assertion. The browser checks PRF support and a local authenticated wrap round trip before requesting activation. The server can check wrap structure but cannot independently verify its plaintext. The old credential stays usable. Removal invalidates sessions using that key and pending logins. Current-key removal is prohibited.

The WebAuthn RP ID, SMTP domain and expected HTTPS host use SEALMX_DOMAIN. Changing the hostname breaks existing WebAuthn bindings. Authenticated sessions expire after 15 minutes. The browser locks at 14 minutes. Only explicitly allowed assertion fields are transmitted. No attestation policy establishes a particular hardware model.

## Delivery rules

Changing acceptance requires a fresh assertion by the active key. The server binds the proposed list, mode and revision to the one-use challenge. A stale revision cannot overwrite a newer policy. The receiver needs the approved names before decryption, so delivery.json stores them in plaintext in the private state directory. A missing file defaults to catch-all for existing deployments. An invalid file blocks startup. Include this file in backups and verify the mode after a restore. SMTP rejection reveals which addresses are accepted.

## Wrap format

For v1 the stable PRF input is SHA-256 of UTF-8 concatenation of "SealMX ", the lowercase hostname, " v1 " and the mailbox recipient. The authenticator derives a credential-specific result. Use that result as HKDF-SHA256 input, the same digest as salt and UTF-8 "SealMX identity v1" as info. The 256-bit result is a nonextractable AES-GCM key. AAD is UTF-8 JSON.stringify([1, location.origin, credential ID, recipient]). The credential ID uses unpadded base64url. The unpadded base64url wrap contains a fresh 12-byte IV, encrypted UTF-8 identity and 16-byte tag. Authentication challenges remain independent of this stable input.

The browser cannot guarantee erasure of JS strings or secrets copied outside the page. A stolen session can read ciphertext or corrupt encrypted preferences. Permanent deletion requires a fresh user-verified assertion by the active key. Its one-use challenge binds the archive name and snapshot revision on the server. Trash membership is a client-side check because the server cannot read the flags. Keep backups. For disclosure guidance see [SECURITY.md](../SECURITY.md).
