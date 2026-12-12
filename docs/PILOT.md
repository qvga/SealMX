# mail.example.test pilot · 2026-12-12

This is a limited receive-only deployment. See [decision 0002](adr/0002-pilot.md). No assurance of general production readiness is implied.

## Owner setup and recovery

Open https://mail.example.test in current Chrome. Select the local mailbox.agekey from ~/.config/sealmx/mail.example.test and register a PRF-capable USB security key. Authenticate again after reload. The file selection is local. Never select recovery.agekey. Both local identity files are mode 0600. They are unencrypted and currently share a machine. Protect an independent offline copy of each, especially the recovery identity. A readable copy of either can decrypt mail.

The server encrypts a setup nonce to the mailbox public recipient. The browser proves possession with the decrypted nonce, then registers and authenticates a credential with user verification. The initial proof changes on restart and the frontend refreshes it before registration. Activation follows a successful local wrap, unwrap and recipient check. The browser uses SHA-256 of UTF-8 "SealMX mail.example.test v1 " followed by the recipient as the PRF input and HKDF salt. HKDF-SHA256 info is "SealMX identity v1". AES-256-GCM uses a random 12-byte IV and UTF-8 JSON.stringify([1, location.origin, credential ID, recipient]) as associated data. Stored wrap is unpadded base64url of IV, ciphertext and tag. Assertions use fresh one-time challenges and an explicit wire allowlist. Sessions are memory-only with Secure, HttpOnly, SameSite Strict cookies, a 15-minute server lifetime and 14-minute UI timer.

Only one credential can be enrolled. Changing it requires an administrator-assisted reset. Back up /var/lib/sealmx/mail, owner.json, mailbox.age and the public configuration before intervention. With a trusted offline machine, verify a downloaded archive without extracting arbitrary paths using

```sh
set -o pipefail
age -d -i /offline/recovery.agekey message.tar.zst.age | zstd -dc | tar -tf -
```

Check the complete pipeline exit status. Expected regular members are message.eml and envelope.json. Do not pipe mail into an executable viewer. No cloud backup or automatic credential recovery is configured.

## Operations

Build locally using the MoonBit version in FEASIBILITY.md, Go 1.26.8, Node 24, npm, Chrome, age, zstd, Python 3 and OpenSSL. Run from repository root with loopback ports 2525 and 8080 free.

```sh
npm ci
pilot/build.sh
pilot/test.sh
tests/run.sh
```

The deployment script uses SSH alias sealmx, transfers the binary, service files and public recipients only, and restarts the service. Run pilot/deploy.sh from the provisioning computer. A fresh install binds SMTP to loopback 2525 until a test succeeds. The existing installation retains SMTP_ADDR=0.0.0.0:25 in /etc/sealmx/config. Changing that setting requires a service restart. Restarts end sessions and ceremonies. Check systemctl status sealmx and sealmx-cert.timer. Stop mail acceptance with sudo systemctl stop sealmx. This also takes the inbox offline. Preserve state when rolling back.

Caddy already terminates HTTPS and proxies to 127.0.0.1:8080. Only Host mail.example.test is accepted. A root timer copies the matching certificate and key from Caddy's Let's Encrypt directory into /etc/sealmx/tls every six hours. Check the source path if the issuer changes. The unprivileged service loads them on each TLS handshake. It has only the bind capability, a 230 MiB cgroup memory ceiling, swap disabled for its cgroup, core limit zero and a private state directory. Avoid exposing the upstream. The server sees plaintext during ingestion and can supply malicious frontend code if compromised.

Mail for any non-empty supported local part at mail.example.test is accepted. No forwarding, relay, outbound mail or SMTP AUTH. STARTTLS is opportunistic. Limits include 10 MiB message size, 32 recipients, 24 connections, four per IP, five-minute connection lifetime, one concurrent DATA processor, 20,000 stored files, approximately 8 GiB mailbox capacity and 2 GiB free disk reserve. Retryable failures may yield duplicates after uncertain commits. No spam classification, server-side pagination, full-text indexing or HTML rendering is included. Monitor mailbox growth and disk space.

## Verification

The local harness uses temporary identities and certificates, a disposable browser and a virtual authenticator. It checks STARTTLS, plaintext SMTP, null sender, repeated transactions, foreign recipient refusal, storage failure, independent two-key archive recovery, login after registration, a stale setup page, plain text reading and locking. Go tests inject write, file fsync, rename and directory fsync errors and verify no-replace semantics. The load test received 10 MiB minus one byte and measured roughly 35 MiB peak process RSS in local runs. Concurrent submissions yielded 250 or 451. These are local results, not capacity guarantees.

On the Ubuntu VM, a synthetic two-recipient message was accepted over verified TLS 1.3 while staged on loopback. Both private identities independently decrypted the retrieved ciphertext on the provisioning computer. The public port 25 listener subsequently completed STARTTLS via server loopback. Public HTTPS returned 200 and unauthenticated listing returned 403. The authoritative MX is 10 mail.example.test. with A 192.0.2.10. Cached previous MX answers can linger. IPv4 UFW allows TCP 25. An external connection timed out with zero SMTP SYNs at the VM before UFW. Check upstream ingress rules and the sending network. No AAAA is configured. Do not enable IPv6 delivery without testing it.

The owner subsequently confirmed incoming mail works and completed enrollment. The server stored the wrapped identity and verified credential in a mode-0600 owner record and closed first-use registration.

## Inbox controls

Unlocking loads an encrypted state snapshot and progressively decrypts the latest 50 previews on the device. Load more to extend coverage. Search covers loaded senders, subjects, delivery recipients and the first 250 body characters. Change sort order to start at the oldest messages. Press J or K to navigate, S to toggle a star, / to search, Delete for confirmation or Esc to close. Settings controls appearance. Only the appearance choice is persisted in browser local storage.

The worker authenticates and validates the archive before returning message data. The source viewer decodes UTF-8 for display and the EML download preserves original bytes. Plaintext attachments are downloaded on explicit request. Unknown and potentially executable extensions receive a .bin suffix. Treat every download as untrusted. Locking revokes in-memory download URLs and clears previews. It cannot revoke files saved to disk.

Read, starred and trashed bits are encrypted together using age to the mailbox recipient and saved to /var/lib/sealmx/mailbox.age. This file is separate from the message archive directory. The recovery recipient can decrypt the messages but does not recover the flags. A SHA-256 revision of the ciphertext prevents silent stale writes. Refresh to see changes from another device. This mechanism cannot prevent malicious rollback by the host.

Delete asks for confirmation before setting the Trash flag. All mail includes Trash. Restore clears that flag. Trashed files continue counting against quotas. Delete forever requires a separate confirmation and removes the named immutable ciphertext after a session and revision check. The server cannot inspect the encrypted Trash flag. A compromised authenticated session can issue a permanent deletion request. Backups and snapshots may still contain deleted archives.

Tests use only synthetic messages. The suite covers cancellation, restore, confirmed permanent deletion, conflicting writes, denied unauthenticated access, attachment filename handling, source downloads, encrypted state after relogin and locking during refresh.
