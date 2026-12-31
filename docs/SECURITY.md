# Security boundaries

Read the [threat model](THREAT-MODEL.md). First use requires proof of possession of the mailbox identity. The browser decrypts a server-generated random token, refreshed on restart, and returns only the token. Never use the recovery key for browser enrollment. An actively compromised server can serve altered JavaScript and capture secrets.

## Credential storage and authorization

The server stores a version 2 owner record with a public mailbox recipient and up to 16 credential slots. Each has a verified public credential, a wrapped copy of the same identity, a plaintext label and creation and last-use times. A legacy single credential is loaded as Original key. Its original creation time is unknown. Its wrap is preserved when a successful login writes the upgraded record.

A key change requires an open session and a new user-verified assertion by the current key. Each step consumes a one-use challenge or pending authorization with a three-minute upper bound. New credentials exclude existing IDs. Only the provisional new credential can sign its test assertion. The browser checks PRF support and a local authenticated wrap round trip before requesting activation. The server can check wrap structure but cannot independently verify its plaintext. The old credential stays usable. Removal invalidates sessions using that key and pending logins. Current-key removal is prohibited.

The WebAuthn RP ID, SMTP domain and expected HTTPS host use SEALMX_DOMAIN. Changing the hostname breaks existing WebAuthn bindings. Only explicitly allowed assertion fields are transmitted. No attestation policy establishes a particular hardware model.

## Auto-lock

The browser locks after 5, 10, 15 or 20 minutes without pointer, keyboard, wheel or touch input. The default is 15 minutes. It compares wall-clock times, so an idle mailbox also locks after the device wakes. The browser reports activity at most every 30 seconds. Open tabs in the same browser share activity. The server expires an idle session within two minutes after the idle limit, and never later than 20 minutes after unlock. Other requests do not renew it. Every session ends 20 minutes after unlock, regardless of activity.

A stolen cookie can report activity, but only until the 20-minute limit. Changing the setting requires a fresh assertion, applies from the next unlock and does not shorten open sessions. The server stores it in lock.json. A missing file means 15 minutes. An invalid file blocks startup.

## Receipt authentication

The Rust helper uses mail-auth with the system resolver. DNS queries expose lookup names to resolvers and authoritative servers. SPF macros can encode sender or connection data in queries. A malicious or compromised DNS path can affect results. No verification result controls SMTP acceptance. The helper runs as the service user, shares the service resource limits and must be trusted with plaintext. It receives no inherited environment or credentials. SMTP passes the envelope context and original message on a pipe. Reports are stored only inside encrypted archives. A compromised gateway can fabricate reports.

Up to two concurrent helpers run outside the publication lock. DNS verification has four seconds and the parent enforces five seconds for the entire process. Oversize headers (128 KiB limit) or a missing header separator leave the report unchecked. Unavailable helpers, timeouts, excess concurrency or reports larger than 16 KiB yield a temporary error. The browser never queries sender domains when opening mail.

The upgrade to mail-auth 0.17.7 on 2026-12-31 made verification of new mail stricter. SPF gives a permanent error at the third lookup without records. DKIM gives a permanent error when the key record excludes email or the signature's hash. Duplicate DMARC records count as no policy. Invalid DMARC policy tags no longer give a permanent error. They count as policy none or as no DMARC record. A From header with a rejected mailbox gives no DMARC domain. Stored reports keep their original results.

When a From header can be read as naming more than one address, the browser shows its raw text with "Unclear sender address" instead of choosing one.

## Abuse limits and known gaps

SMTP connection limits and the login rate limit count an IPv4 address or an IPv6 /64 as one peer. A provider that sends from several addresses in one /64 shares four connections. The login limit trusts the last X-Forwarded-For entry, so the proxy must overwrite client-supplied values and the upstream must stay private. Nostr relay connections refuse private, shared, documentation, reserved and IPv4-embedding IPv6 destinations after DNS resolution. A NAT64-only host cannot reach relays.

These limits do not stop a distributed sender. Two addresses can hold all five DATA readers for up to five minutes and six can hold all 24 connections. Other senders then receive temporary failures. About eleven peers can evict a pending owner login before it completes. The service sets HSTS for one year, without subdomains, and same-origin opener and resource policies on every response.

## Delivery rules

Changing acceptance requires a fresh assertion by the active key. The server binds the proposed list, mode and revision to the one-use challenge. A stale revision cannot overwrite a newer policy. The receiver needs the approved names before decryption, so delivery.json stores them in plaintext in the private state directory. A missing file defaults to catch-all for existing deployments. An invalid file blocks startup. Include this file in backups and verify the mode after a restore. SMTP rejection reveals which addresses are accepted.

## Wrap format

For v1 the stable PRF input is SHA-256 of UTF-8 concatenation of "SealMX ", the lowercase hostname, " v1 " and the mailbox recipient. The authenticator derives a credential-specific result. Use that result as HKDF-SHA256 input, the same digest as salt and UTF-8 "SealMX identity v1" as info. The 256-bit result is a nonextractable AES-GCM key. AAD is UTF-8 JSON.stringify([1, location.origin, credential ID, recipient]). The credential ID uses unpadded base64url. The unpadded base64url wrap contains a fresh 12-byte IV, encrypted UTF-8 identity and 16-byte tag. Authentication challenges remain independent of this stable input.

The browser cannot guarantee erasure of JS strings or secrets copied outside the page. A stolen session can read ciphertext or corrupt encrypted preferences. Permanent deletion requires a fresh user-verified assertion by the active key. Its one-use challenge binds the archive name, or the full list of names when emptying Trash, and the snapshot revision on the server. A stale revision deletes nothing. Trash membership is a client-side check because the server cannot read the flags. Keep backups. For disclosure guidance see [SECURITY.md](../SECURITY.md).
