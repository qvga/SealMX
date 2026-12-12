# SealMX — Master Engineering Specification

## 1. Role and mission

You are the principal software architect, security engineer, implementation engineer, and project orchestrator responsible for designing, implementing, testing, documenting, and delivering SealMX.

Do not merely produce an architecture proposal or prototype. Build a complete, working application incrementally, with verified functionality at every milestone.

Make reasonable engineering decisions independently. Document significant decisions, assumptions, trade-offs, and deviations from this specification.

Prioritize:

1. Security and data integrity.
2. Reliability.
3. Simplicity.
4. Maintainability.
5. Standards compliance.
6. Minimal resource consumption.
7. User experience.

Avoid unnecessary abstractions, microservices, infrastructure, dependencies, and configuration.

Prefer removing complexity over managing complexity.

---

# 2. Product definition

SealMX is a lightweight, self-hosted, receive-only email server with asymmetric encryption at ingress and client-side decryption.

It is not a traditional mail server.

It accepts email through standard SMTP, immediately encrypts each received message using a public encryption key, and stores the encrypted message as a self-contained file.

An integrated web application presents these encrypted messages through a conventional email client interface.

Authentication and cryptographic unlocking are performed using WebAuthn/FIDO2 security keys, such as YubiKeys.

All message decryption takes place inside the user's browser.

The server must never require access to the private mailbox encryption key.

## Product tagline

Receive. Seal. Read.

## Product description

A minimal, passwordless, self-hosted email receiver that encrypts incoming messages before persistent storage and decrypts them exclusively on the user's device.

---

# 3. Scope

## Required functionality

- Public SMTP receiver.
- Support for one or more configured email domains.
- Explicit recipient allowlists and optional catch-all addresses.
- STARTTLS.
- Original RFC 5322 message preservation.
- SMTP envelope preservation.
- TAR packaging.
- Zstandard compression.
- age-compatible asymmetric encryption.
- Filesystem-based persistent storage.
- Embedded HTTP server.
- Browser-based WebAssembly mail client.
- WebAuthn authentication.
- WebAuthn PRF-based unlocking of mailbox encryption keys.
- Multiple registered security keys.
- Offline recovery keys.
- Local MIME parsing.
- Attachment downloading.
- Local mailbox search.
- Encrypted mailbox metadata.
- Encrypted archive export.
- Minimal administration tools.

## Explicit non-goals

Do not implement:

- Outgoing email.
- SMTP submission.
- SMTP relay.
- IMAP.
- POP3.
- JMAP.
- Email forwarding.
- Reply or compose functionality.
- Traditional password authentication.
- OAuth login.
- User registration.
- Multi-tenant SaaS functionality.
- Shared mailboxes.
- Calendars or contacts.
- External analytics.
- Cloud service dependencies.
- Server-side full-text search.
- Server-side message decryption.
- A server-side database.
- Kubernetes.
- Redis.
- Background job infrastructure.
- Microservices.

The initial version targets a single mailbox owner with multiple email addresses and multiple authentication devices.

---

# 4. Core architecture

Implement the following pipeline:

**Ingress:**

Internet → SMTP → Original EML + SMTP envelope → TAR → Zstandard → age → Persistent filesystem

**Reading:**

Browser → WebAuthn authentication → WebAuthn PRF → Unlock age identity → Fetch encrypted files → Decrypt locally → Decompress → Extract TAR → Parse MIME → Render message

The application consists of three logical components:

1. Native MoonBit backend.
2. MoonBit WebAssembly frontend.
3. Shared MoonBit packages.

The backend should be distributed as a single native executable where technically feasible.

The frontend should be distributed as a self-contained collection of static assets.

Support both embedded frontend hosting and independently deployed frontend hosting.

Do not make these separate microservices.

---

# 5. Technology requirements

Use MoonBit as the primary language for the entire application.

## Backend

- MoonBit native target.
- Official MoonBit asynchronous runtime.
- TCP sockets.
- HTTP server.
- TLS using established implementations.
- Native filesystem APIs.
- Structured concurrency where supported.

## Frontend

- MoonBit compiled to WebAssembly.
- Prefer wasm-gc when browser compatibility and dependencies permit it.
- Use Wasm1 if it provides materially better compatibility.
- Minimal JavaScript glue for browser APIs.
- Standard HTML and CSS.
- Web Workers for expensive operations where beneficial.
- WebAuthn through the browser's native API.
- Web Crypto API where appropriate.

Do not introduce React, Angular, Vue, or a JavaScript application framework unless a demonstrated technical blocker requires it.

JavaScript interoperability is acceptable for browser functionality that MoonBit cannot access directly.

Node.js may be used as a development or build-time tool if necessary, but must not be required as a production runtime.

## Candidate libraries

Investigate and validate:

- moonbitlang/core
- moonbitlang/async or moonbitlang/core/async
- moonbitstack/moonmail
- moonbitstack/moonseal
- moonbitstack/moonzip

Additional candidates:

- Typage / @age/age-encryption
- age reference CLI
- age-plugin-fido2prf
- Established WebAuthn verification libraries

Do not assume that documented functionality is compatible with every compilation target.

Pin the compiler version and dependency versions after validation.

## Dependency policy

Prefer MoonBit implementations when they are sufficiently mature.

However, do not sacrifice security to achieve a completely pure MoonBit implementation.

If a security-critical library is missing or insufficiently mature:

1. Investigate established implementations.
2. Prefer a small interoperability layer.
3. Isolate the foreign implementation behind a narrow interface.
4. Document the reason in an architecture decision record.
5. Preserve the ability to replace it later.

A minimal Rust, C, or JavaScript adapter is acceptable when necessary.

Do not implement custom cryptographic primitives or an improvised WebAuthn verifier simply to avoid another language.

---

# 6. Mandatory research and feasibility phase

Before implementing the application, create a working feasibility project.

Read current official documentation rather than relying on previously learned MoonBit APIs.

Use:

- https://docs.moonbitlang.com/
- https://mooncakes.io/
- https://mooncakes.io/skills
- https://mooncakes.io/docs/moonbitstack/moonmail
- https://mooncakes.io/docs/moonbitstack/moonseal
- https://mooncakes.io/docs/moonbitstack/moonzip
- https://docs.moonbitlang.com/en/stable/tutorial/fullstack-one-project.html

Load relevant MoonBit skills into the coding environment.

## Required feasibility experiments

### Experiment A: native backend

Demonstrate that MoonBit can:

- Listen on a TCP socket.
- Handle concurrent connections.
- Serve HTTP requests.
- Read and write files.
- Perform TLS communication.
- Obtain cryptographically secure randomness.
- Perform durable file writes.
- Atomically rename files.
- Synchronize files and directories to persistent storage.
- Shut down gracefully.

Verify actual Linux support on both x86-64 and ARM64.

An emulated ARM64 test is useful but must not be represented as a successful real-hardware deployment.

### Experiment B: browser frontend

Demonstrate that a MoonBit WebAssembly application can:

- Render an HTML interface.
- Call JavaScript browser APIs.
- Fetch binary data.
- Access WebAuthn.
- Access Web Crypto.
- Process binary files.
- Communicate with a Web Worker if required.

### Experiment C: encryption interoperability

Demonstrate:

- MoonBit-generated age ciphertext decrypts using the official age CLI.
- Official age-generated ciphertext decrypts using the chosen browser implementation.
- Multiple recipients work correctly.
- Truncated and modified ciphertext fails verification.
- Incorrect private keys fail safely.
- Every advertised encryption backend obtains randomness from an operating-system or browser CSPRNG.

Investigate the security maturity, implementation history, known vulnerabilities, and independent review status of the selected cryptographic libraries.

Passing interoperability tests is not equivalent to a security audit.

### Experiment D: SMTP

Demonstrate that the selected SMTP library can:

- Receive raw message bytes.
- Preserve the original envelope.
- Accept multiple recipients.
- Negotiate STARTTLS.
- Control the final SMTP DATA response.
- Return a temporary failure when persistent storage fails.

Reject any SMTP abstraction that automatically acknowledges a message before application-controlled durable storage.

### Experiment E: WebAuthn PRF

Build a standalone browser demonstration that:

1. Generates a mailbox age key pair.
2. Registers a WebAuthn credential.
3. Obtains a PRF result.
4. Wraps the private age identity.
5. Discards the plaintext identity.
6. Reloads the application.
7. Authenticates again.
8. Obtains the same credential-specific PRF result.
9. Unwraps the identity.
10. Successfully decrypts a previously encrypted message.

Repeat with two independent security keys.

Test unsupported PRF behavior.

Determine which browsers, authenticators, and operating systems actually support the required functionality.

Virtual authenticators can be used for automated testing but do not replace physical YubiKey validation.

### Experiment F: WebAuthn server verification

Identify a mature WebAuthn verifier.

Prefer a suitable MoonBit library if one exists and satisfies the security requirements.

If unavailable, investigate a narrowly scoped integration with an established implementation such as webauthn-rs.

Do not create a custom WebAuthn verifier from scratch.

## Feasibility deliverable

Create:

docs/FEASIBILITY.md

Include:

- Tested compiler version.
- Tested dependency versions.
- Compilation targets.
- Working APIs.
- Missing functionality.
- Reproducible experiments.
- Security concerns.
- Required interoperability layers.
- Platform compatibility.
- Unresolved blockers.
- Final technology decisions.

Do not claim that hardware, browsers, or deployment environments have been tested unless they actually have been tested.

---

# 7. Repository structure

Use a single MoonBit project wherever practical.

Suggested structure:

- server/
  - smtp/
  - http/
  - storage/
  - auth/
  - config/
  - lifecycle/
- client/
  - app/
  - auth/
  - crypto/
  - mailbox/
  - mime/
  - search/
  - storage/
  - ui/
  - browser/
- shared/
  - envelope/
  - archive/
  - protocol/
  - identifiers/
  - encryption/
  - validation/
- adapters/
- cli/
- web/
- tests/
  - unit/
  - integration/
  - interoperability/
  - security/
  - fixtures/
  - e2e/
- deploy/
- docs/

Adapt the actual package layout to MoonBit conventions.

Shared packages must not depend on server-only functionality.

Use explicit compilation targets and target-specific adapters.

Avoid creating unnecessary packages for trivial functionality.

---

# 8. SMTP receiver

Implement a receive-only SMTP daemon.

Default public port: TCP 25.

Use an established SMTP protocol implementation.

Do not implement the SMTP protocol from scratch if the selected library provides the necessary server functionality.

## Protocol requirements

Support:

- EHLO
- HELO
- MAIL FROM
- RCPT TO
- DATA
- RSET
- NOOP
- QUIT
- STARTTLS
- SIZE
- 8BITMIME

Support additional SMTP extensions only after validating their semantics and implementation.

Do not advertise PIPELINING, SMTPUTF8, CHUNKING, BINARYMIME, or DSN unless their advertised behavior is correctly implemented.

Handle SMTP dot transparency correctly.

Preserve original RFC 5322 message bytes after standard SMTP transport decoding.

Do not parse and reserialize received messages before storage.

Do not alter MIME boundaries, attachment encodings, line endings, or headers unnecessarily.

Do not perform MIME parsing during SMTP ingress.

If adding a Received trace header, preserve the original message separately or clearly document the exact transformation. Prefer preserving the original DATA bytes and recording gateway metadata in the envelope.

## Recipient validation

Support multiple configured domains.

Each domain may have:

- Explicitly accepted addresses.
- An optional catch-all policy.

Reject unknown domains and recipients during RCPT TO.

Do not accept messages for arbitrary external domains.

Never become an open relay.

Do not perform SMTP AUTH on the public inbound listener.

Handle null reverse paths correctly.

## SMTP limitations

Make limits configurable.

Suggested defaults:

- Maximum message size: 25 MiB.
- Maximum concurrent DATA transactions: 4.
- Maximum concurrent connections: 32.
- Maximum recipients per transaction: 100.
- SMTP command timeout: 60 seconds.
- DATA inactivity timeout: 120 seconds.
- Maximum persistent storage: 10 GiB.

Implement:

- Global concurrency limits.
- Per-client connection limits.
- Bounded input buffers.
- SMTP line-length limits.
- Slow-client protection.
- Disk space protection.
- Connection and transaction deadlines.

Do not allow hostile connections to exhaust RAM, disk space, descriptors, or worker capacity.

Enforce a global memory budget in addition to individual message limits.

## SMTP acknowledgement invariant

The most important invariant in SealMX is:

**Never return SMTP 250 success after DATA until the entire encrypted message has been durably committed to persistent storage.**

The sequence must be:

1. Receive complete message.
2. Validate message limits and transaction state.
3. Package message and envelope.
4. Compress archive.
5. Encrypt archive.
6. Finish all encryption and compression streams.
7. Flush encrypted temporary file.
8. Synchronize file contents.
9. Atomically rename file into final storage.
10. Synchronize the parent directory.
11. Return SMTP 250.

If any required step fails, do not acknowledge successful delivery.

Return an appropriate temporary SMTP failure when retrying may resolve the problem.

Never silently discard accepted messages.

Understand that a connection failure after storage but before the SMTP acknowledgement reaches the sender may result in duplicate delivery. SMTP does not provide exactly-once delivery.

Do not attempt to eliminate duplicates using Message-ID alone.

## Spam and abuse

Do not implement a full spam-filtering platform in the initial version.

Allow future integration of:

- SPF.
- DKIM.
- DMARC.
- DNS-based reputation.
- Rspamd or equivalent tools.

Never send unsolicited bounce messages.

Reject unacceptable messages during the original SMTP transaction where possible.

---

# 9. Message archive format

Every accepted SMTP transaction produces one self-contained encrypted file.

File extension:

.tar.zst.age

The decrypted TAR archive contains exactly two required entries:

- envelope.json
- message.eml

## message.eml

Contains the original RFC 5322 message, including MIME structure.

Preserve:

- Headers.
- Message body.
- Plain-text alternatives.
- HTML alternatives.
- Inline images.
- Attachments.
- Message-ID.
- Threading headers.
- DKIM headers.
- Unknown and future headers.

Do not normalize or reconstruct the original message unnecessarily.

## envelope.json

Define a versioned schema containing:

- schema_version
- message_id
- received_at
- mail_from
- rcpt_to
- remote_ip
- helo
- smtp_utf8
- tls_used
- tls_version
- gateway_id
- message_size
- message_sha256

Use appropriate nullable fields.

Represent a null SMTP reverse path explicitly.

Preserve all accepted SMTP recipients.

The SMTP envelope must not be confused with the visible From, To, CC, or BCC message headers.

Do not fabricate missing BCC information.

The actual delivery recipients are available through the envelope, but the complete original BCC list may not be recoverable.

Document SMTP extension metadata when applicable.

## Archive security

Treat even decrypted archives as untrusted input.

Accept only expected regular-file entries.

Reject:

- Absolute paths.
- Path traversal.
- Symlinks.
- Hardlinks.
- Device files.
- Duplicate required entries.
- Unexpected oversized entries.
- Invalid archive metadata.
- Unsupported schema versions.

Do not extract archives directly into arbitrary filesystem paths.

Prefer extracting into bounded in-memory structures.

## Compression

Use Zstandard.

Default compression level: 3.

Make compression level configurable if useful.

Compress before encryption.

Do not compress ciphertext.

Enforce decompressed size limits.

Be aware that encrypted file size and compression ratio may reveal information. Do not claim that message sizes are hidden.

## TAR buffering

TAR requires entry sizes to be known before writing entry headers.

For the initial implementation, buffer the original EML in bounded RAM.

Do not write a plaintext temporary EML file.

Use global memory limits and bounded concurrent transactions.

If streaming becomes necessary later, investigate alternative archive arrangements or encrypted staging without weakening the plaintext-storage invariant.

---

# 10. Persistent storage

Use the filesystem as the sole authoritative message store.

Do not introduce a database on the server.

Suggested layout:

- /var/lib/sealmx/
  - config.toml
  - mailbox/
    - recipients.txt
    - messages/
    - staging/
    - credentials/
    - wrapped-identities/
    - encrypted-state/
  - tls/

Store each message under an opaque, randomly generated identifier.

Prefer cryptographically random UUIDv4 identifiers if minimizing timestamp leakage is desirable.

The message ID used in the storage path must not come from the sender.

Do not use:

- Sender addresses.
- Recipient addresses.
- Subject lines.
- Email Message-ID values.
- Attachment names.

as filesystem paths.

## Atomic writes

Create encrypted temporary files on the same filesystem as the final destination.

Use restrictive permissions.

Prevent unintended overwrites.

Make messages visible to the HTTP API only after successful commit.

On startup, recover or safely quarantine incomplete encrypted staging files.

Do not promote partially written ciphertext.

Treat corrupted files as errors rather than silently deleting them.

## Filesystem durability

Verify that the runtime exposes the necessary filesystem durability operations.

If MoonBit lacks fsync, directory synchronization, or required atomic file operations, implement a minimal native adapter.

Test actual behavior under process termination and storage failures.

Do not treat flush or close alone as equivalent to durable storage.

## Storage limits

Track encrypted storage consumption.

Reserve adequate space for concurrent writes.

Reject new SMTP transactions temporarily when storage capacity is exhausted.

Never automatically delete existing messages to make room for incoming mail.

---

# 11. Cryptographic architecture

Use standard age encryption for all message files.

Use a separate mailbox encryption key pair for each independent mailbox or future key generation.

For version 1, use interoperable X25519 age recipients.

Evaluate future hybrid or post-quantum age recipients separately after confirming native and browser compatibility.

Do not introduce custom ciphertext formats for message encryption.

## Key ownership

Generate the mailbox age key pair inside a trusted client.

The server receives:

- Public age recipient.
- Encrypted private-key containers.
- Public WebAuthn credential information.
- Non-secret key identifiers and version information.

The server must never receive:

- Plaintext age private identity.
- WebAuthn PRF output.
- Derived key-encryption keys.
- Plaintext mailbox metadata.
- Plaintext decrypted messages.

Ordinary SMTP ingress is necessarily an exception to the last condition because the receiver initially receives the message in plaintext before encryption.

## Multiple encryption recipients

Allow a message to be encrypted to multiple age recipients.

Use this for an optional independent offline recovery recipient.

The normal FIDO2 enrollment process should not require adding a new age recipient for every YubiKey.

Distinguish between:

- Message encryption recipients.
- Authentication credentials.
- Key-wrapping credentials.
- Recovery keys.

They have different purposes.

## No plaintext persistence

On the server, never intentionally persist:

- Original EML files.
- Unencrypted SMTP envelopes.
- Decrypted attachments.
- Decrypted message indexes.
- Private mailbox identities.

Disable unnecessary core dumps.

Disable unencrypted swap or use an appropriately protected swap configuration.

Avoid sensitive data in logs, tracing, error messages, crash reports, and telemetry.

Document that data remains temporarily accessible in process memory during SMTP receipt.

---

# 12. WebAuthn and FIDO2 authentication

Use WebAuthn as the only normal interactive authentication method.

Primary supported authenticator: FIDO2 hardware security keys, especially YubiKeys.

Compatible platform passkeys may be supported when explicitly enabled.

If the owner requires hardware-only credentials, investigate attestation and authenticator policy requirements. Browser hints alone do not prove that a credential belongs to a physical hardware security key.

Require user verification.

## Authentication and decryption separation

Authentication and cryptographic unlocking are distinct operations.

Successful WebAuthn authentication authorizes access to encrypted files.

A successful PRF-based key unwrap unlocks the private age identity.

Authentication alone must never expose decrypted messages.

## WebAuthn verification

Use an established verifier.

Verify:

- Challenge.
- Challenge expiration.
- Challenge single-use semantics.
- Ceremony type.
- Expected origin.
- Expected RP ID.
- RP ID hash.
- Credential ownership.
- Cryptographic signature.
- User presence.
- Required user verification.
- Applicable authenticator counter and backup-state semantics.

Do not blindly enforce strictly increasing counters for authenticators that legitimately use zero or synchronized credential counters.

Use securely generated random challenges.

Do not implement a custom authentication protocol.

## Sessions

Use opaque random session identifiers.

Prefer in-memory server-side sessions for version 1.

Server restart may invalidate existing sessions.

Session cookies must use:

- Secure.
- HttpOnly.
- Appropriate SameSite.
- Restricted path.
- Appropriate expiration.

Rotate sessions after authentication.

Revoke sessions after credential removal where applicable.

Implement CSRF protection and origin checks for state-changing endpoints.

Rate-limit authentication attempts.

---

# 13. WebAuthn PRF key wrapping

Use WebAuthn PRF to protect access to the private mailbox age identity.

The private age identity is the vault secret.

Do not encrypt each individual email using a FIDO2 PRF output.

The SMTP server must be able to encrypt incoming messages while all security keys are offline.

## Recommended design

Generate one mailbox age identity.

For each enrolled WebAuthn credential:

1. Obtain a credential-specific PRF result.
2. Derive a key-encryption key using a documented, domain-separated key derivation scheme.
3. Wrap the mailbox age identity using authenticated encryption.
4. Store the wrapped identity on the server.
5. Discard transient PRF and wrapping-key material.

Prefer an established interoperable wrapping format, such as the age FIDO2 PRF ecosystem, if it satisfies the application requirements.

Investigate:

- https://github.com/FiloSottile/typage
- https://words.filippo.io/passkey-encryption/
- age-plugin-fido2prf

If this approach requires a separate authenticator ceremony or cannot be integrated cleanly with authentication, document the trade-off.

An acceptable alternative is a small, precisely specified and versioned key-wrapping envelope using:

- WebAuthn PRF.
- HKDF-SHA256.
- AES-256-GCM through Web Crypto.
- Fresh random 96-bit nonce for each wrap.
- Authenticated associated data binding the wrapped identity to its expected context.

Use established cryptographic primitives and APIs exclusively.

Document the exact encoding, derivation parameters, associated data, nonce handling, and versioning.

Do not create an undocumented proprietary encryption construction.

## PRF inputs

PRF inputs must remain stable for the corresponding wrapped identity.

Authentication challenges must always be fresh.

These are different values.

For multiple credentials, ensure that the correct credential-specific PRF input is used.

Detect whether PRF is supported during enrollment and authentication.

Do not create a credential that is presented as capable of unlocking the mailbox unless PRF-based unlocking has actually been tested.

If an authenticator lacks PRF support, show a clear compatibility error.

Do not silently downgrade to a password or weaker encryption scheme.

## Serialization

Never transmit PRF outputs to the server.

Serialize WebAuthn authentication responses using an explicit allowlist of required fields.

Do not blindly serialize the complete credential object or extension results.

Include automated network-level tests verifying that PRF outputs never appear in HTTP requests.

## Unlocking

The normal unlocking flow:

1. Obtain a fresh authentication challenge.
2. Request a WebAuthn assertion with PRF evaluation.
3. Send only required authentication data to the server.
4. Obtain an authenticated session.
5. Fetch the credential-specific wrapped age identity.
6. Derive the local key-encryption key.
7. Decrypt the identity locally.
8. Verify that the derived public age recipient matches the expected mailbox key.
9. Unlock the mailbox UI.

Use one authenticator interaction where supported.

Allow separate authentication and unlocking interactions when necessary.

## Multiple YubiKeys

Support multiple independent credentials wrapping the same private identity.

Adding a new YubiKey must not require re-encrypting existing messages.

Credential enrollment requires an already authenticated and unlocked owner session.

Require a fresh user-verification ceremony for security-sensitive changes.

Do not activate a newly enrolled credential until its wrapped identity has been successfully created and verified.

Support:

- List credentials.
- Rename credentials.
- Enroll additional credentials.
- Remove credentials.
- Display credential creation and last-used times.
- Detect unsupported credentials.

Prevent accidental removal of the final functional unlocking credential unless a verified recovery path exists.

## Revocation semantics

Removing a WebAuthn credential revokes future normal access through that credential.

It does not retroactively revoke a private age identity that has already been extracted or copied.

Document this clearly.

If the private age identity is compromised, generate a new mailbox encryption key pair and use it for future incoming messages.

Provide an explicit migration or archival strategy for old keys.

Do not pretend that deleting a wrapped identity provides retroactive cryptographic revocation.

---

# 14. Recovery and initial provisioning

Do not allow the first unauthenticated web visitor to claim ownership of a newly deployed server.

Initial provisioning must require an explicit local administrative action.

Suggested approach:

1. Administrator runs sealmx setup.
2. Generate a short-lived, high-entropy enrollment token.
3. Bind enrollment to an explicitly configured origin.
4. Owner opens the setup page.
5. Generate age key pair locally.
6. Enroll the first FIDO2 credential.
7. Create the wrapped identity.
8. Upload only permitted public and encrypted material.
9. Verify successful unlocking.
10. Permanently invalidate the enrollment token.
11. Disable initial setup mode.

The SMTP receiver must not accept email until a valid encryption recipient has been configured.

## Recovery

Support exporting the standard age private identity for offline backup through an explicitly authorized operation.

Clearly warn that the exported identity can decrypt the mailbox.

Recommend registering at least two security keys.

Provide a documented local administrative recovery process that can reopen enrollment without exposing existing private keys to the server.

Recovery must require possession of the actual offline recovery secret to recover historical messages.

Do not implement email-based password resets or recovery questions.

Do not provide an administrative decryption backdoor.

---

# 15. HTTP API

Use a minimal, versioned HTTP API.

All message data transferred by the API must remain encrypted.

Suggested endpoints:

## Authentication

- POST /api/v1/auth/options
- POST /api/v1/auth/verify
- POST /api/v1/auth/logout
- GET /api/v1/auth/session

## Credentials

- GET /api/v1/credentials
- POST /api/v1/credentials/options
- POST /api/v1/credentials/register
- PATCH /api/v1/credentials/{id}
- DELETE /api/v1/credentials/{id}

## Mailbox keys

- GET /api/v1/mailbox/recipients
- GET /api/v1/mailbox/wrapped-identities/{credential_id}
- PUT /api/v1/mailbox/wrapped-identities/{credential_id}

## Messages

- GET /api/v1/messages
- GET /api/v1/messages/{id}
- DELETE /api/v1/messages/{id}

## Encrypted client state

- GET /api/v1/state
- PUT /api/v1/state

## Health

- GET /health

These are proposed endpoint names, not an immutable contract.

Keep the API as small as possible.

## Message listing

Return only non-secret storage metadata, such as:

- Opaque message identifier.
- Ciphertext size.
- Ciphertext integrity hash.
- Pagination cursor.

Document any exposed timestamps or other metadata.

Do not return subjects, senders, recipients, or attachment metadata in plaintext.

## Message downloading

Return ciphertext directly using application/octet-stream.

Support bounded streaming responses.

Do not Base64-encode binary mail files inside JSON.

Use appropriate private caching policies.

Range requests are optional.

## Encrypted state synchronization

Use opaque encrypted state blobs for synchronized read/unread status, labels, and other client metadata.

Use versioning or ETag-based conditional updates to avoid silent overwrites between devices.

The server must not interpret encrypted mailbox state.

## Deletion

Deleting a message is an explicitly authorized destructive action.

Implement confirmation in the UI.

Prefer encrypted trash or a reversible deletion policy before permanent deletion.

Do not claim that deleting ciphertext guarantees deletion from historical filesystem snapshots or backups.

---

# 16. Browser mail client

Build a conventional, clean, desktop-oriented email client.

The interface must also work on mobile devices.

Use a minimalist design with good information density.

Do not design a marketing website.

Do not add decorative dashboards.

## Main layout

Desktop:

- Left sidebar for mailbox navigation.
- Message list.
- Message reading pane.

Mobile:

- Mailbox navigation.
- Message list.
- Separate message view.
- Back navigation.

## Sidebar

Include:

- Inbox.
- All mail.
- Unread.
- Starred.
- Trash.
- Settings.
- Lock mailbox.

Do not include Compose, Send, Sent, Drafts, Reply, Reply All, or Forward actions.

## Message list

Display locally decrypted information:

- Sender.
- Subject.
- Preview.
- Date.
- Unread indicator.
- Attachment indicator.
- Starred indicator.

Support:

- Sorting.
- Search.
- Selection.
- Keyboard navigation.
- Read/unread state.
- Starred state.
- Deletion.

## Reading pane

Display:

- Subject.
- From.
- To.
- CC.
- Date.
- Reply-To when present.
- Actual SMTP delivery recipients.
- Plain-text body.
- HTML body when safe.
- Attachments.
- Expandable technical headers.

Distinguish actual envelope recipients from visible To and CC headers.

Do not label all hidden envelope recipients as BCC.

## Attachments

Support:

- Filename display.
- File size.
- MIME type.
- Local downloading.

Do not automatically execute or preview active content.

Treat SVG, HTML, and other executable or script-capable attachment formats as potentially hostile.

Never trust attachment filenames as filesystem paths.

Revoke temporary blob URLs after use.

## Raw message

Support:

- View original headers.
- Download original EML.
- Download SMTP envelope JSON.
- Download encrypted TAR.ZST.AGE.

---

# 17. Hostile email content

Every email must be treated as potentially malicious.

An attacker can deliver arbitrary content directly to the SMTP receiver.

Email rendering is therefore a security-critical operation.

## Default rendering

Prefer plain-text rendering initially.

Render plain text using text nodes rather than HTML injection.

## HTML rendering

Only implement HTML email rendering after validating an established sanitization approach.

Use a sandboxed iframe with a restrictive security policy.

Do not grant:

- Script execution.
- Same-origin access.
- Form submission.
- Top-level navigation.
- Unrestricted popups.
- Access to parent-window state.

Strip or neutralize:

- Scripts.
- Event handlers.
- Dangerous URL schemes.
- Forms.
- Embedded executable content.
- Remote CSS.
- External fonts.
- Tracking pixels.
- Automatically loaded external resources.
- CSS constructs capable of unexpected network requests.

Resolve permitted CID images locally through the parsed MIME structure.

Block remote images by default.

Warn users before enabling external resources.

External resources can disclose IP addresses, message-opening time, and tracking identifiers.

Do not render raw email HTML inside the application's own DOM.

Do not pass unsanitized email content to an HTML-producing API.

## Parser limits

Apply limits to:

- MIME nesting depth.
- Number of MIME parts.
- Header size.
- Header count.
- Attachment size.
- Base64-decoded output.
- Compressed and decompressed archive sizes.
- HTML document complexity.

Malformed messages must not crash or permanently block the mailbox.

---

# 18. Browser storage and search

The server cannot search encrypted message contents.

Build the search functionality locally.

## Initial version

Use an in-memory index populated from locally decrypted message metadata.

Support search by:

- Subject.
- Sender.
- Recipient.
- Message body.
- Attachment filename.

Build the index incrementally.

Do not block the UI while indexing large mailboxes.

## Persistent browser storage

Use IndexedDB or OPFS for caching encrypted message files.

Do not persist plaintext EML, message content, attachment data, private identities, or unencrypted search indexes.

If implementing a persistent search index, encrypt it using a dedicated client-side key protected by the mailbox key architecture.

Do not reuse cryptographic keys across unrelated purposes without appropriate domain separation.

Do not introduce SQLite WASM until the in-memory or encrypted browser-storage approach is demonstrated to be inadequate.

## Synchronization

Implement:

- Initial synchronization.
- Incremental refresh.
- Pagination.
- Lazy message downloading.
- Bounded concurrent decryption.
- Progress reporting.
- Cancellation.
- Recovery from corrupt files.
- Cache invalidation.

Avoid repeatedly downloading the entire mailbox.

## Multi-device state

Encrypt synchronized read/unread state, starred state, and labels locally.

Use a documented conflict-resolution strategy.

Do not leak plaintext metadata to the server for convenience.

---

# 19. Client unlocking lifecycle

Keep the plaintext private age identity available only for the active unlocked client session.

Do not persist it in:

- localStorage.
- sessionStorage.
- IndexedDB.
- OPFS.
- Cookies.
- Service worker caches.

Where practical, isolate decryption operations in a dedicated worker.

Lock the mailbox on:

- Explicit logout.
- Explicit lock command.
- Configurable inactivity timeout.
- Authentication session expiration.

On lock:

- Terminate or reset the cryptographic worker.
- Discard private identity references.
- Clear decrypted message views.
- Clear decrypted search state.
- Release attachment buffers.
- Revoke blob URLs.
- Cancel ongoing decryption tasks.

Use best-effort memory cleanup.

Do not claim guaranteed zeroization of all browser, JavaScript, or garbage-collected memory.

A WebAssembly worker improves isolation and lifecycle management, but does not defend against malicious trusted-origin application code.

---

# 20. Threat model

Create docs/THREAT-MODEL.md before production implementation.

Explicitly distinguish the following threat scenarios.

## Protected against

Subject to correct implementation:

- Theft of persistent encrypted message files.
- Exposure of encrypted backups.
- Theft of server disk snapshots.
- Exposure of wrapped private-key containers.
- Exposure of public encryption recipients.
- Loss of a single enrolled security key when another valid recovery method exists.

## Not inherently protected against

- Active compromise of the SMTP receiver while plaintext mail is arriving.
- Malicious modification of the SMTP recipient configuration.
- Message deletion by a compromised server.
- Server denial of service.
- Compromised client devices.
- Malicious browser extensions.
- Compromised frontend code.
- XSS in trusted application code.
- Traffic analysis.
- Encrypted file size analysis.
- Historical mail exposure after compromise of the corresponding private age identity.

SMTP ingress encryption is not sender-to-recipient end-to-end encryption.

Do not market SealMX as providing end-to-end encryption for ordinary inbound email.

## Authenticity limitations

age encryption protects ciphertext confidentiality and integrity.

It does not by itself prove who created a ciphertext.

Anyone possessing the public recipient can create a valid encrypted message.

Do not treat successful age decryption as proof of the sender's authenticity.

Preserve envelope and mail headers for separate provenance and authentication evaluation.

---

# 21. Frontend trust boundary

This is a critical architectural requirement.

If the same compromised server that stores encrypted messages can modify the frontend application, it can potentially steal the private identity the next time the user unlocks the mailbox.

WebAssembly does not solve this problem.

Implement two deployment modes.

## Mode A: integrated

The MoonBit backend serves:

- SMTP.
- HTTP API.
- Static frontend assets.

This is the simplest installation.

It protects against passive storage exposure, but does not protect historical mail against an actively compromised frontend-serving server when the user subsequently unlocks the mailbox.

Clearly document this limitation.

## Mode B: isolated frontend

Recommended for stronger security.

Deploy the static frontend independently of the untrusted SMTP/storage host.

Use a dedicated frontend origin and WebAuthn RP ID.

The storage host must not be able to change the frontend code.

The frontend communicates with the encrypted storage API through a narrowly scoped interface.

Prefer an independently trusted same-origin reverse proxy where practical.

Ensure that proxying backend responses cannot cause attacker-controlled responses to be served as executable frontend content.

For direct cross-origin API access, enforce exact origin allowlists, restricted CORS configuration, and appropriate credential handling.

Do not use wildcard credentialed CORS.

Do not allow backend responses to dynamically define scripts or executable application code.

Do not rely solely on Subresource Integrity when the same compromised host controls the root HTML document.

## Frontend supply-chain security

- Bundle dependencies locally.
- Do not use CDN scripts.
- Do not load remote fonts.
- Do not add analytics.
- Do not add third-party widgets.
- Pin dependencies.
- Produce versioned build artifacts.
- Publish release checksums.
- Consider reproducible builds.

Configure a restrictive Content Security Policy compatible with the selected WebAssembly target.

Avoid unsafe-inline and general unsafe-eval.

Enable only the minimum WebAssembly-related policy exceptions required by the actual runtime.

---

# 22. Configuration

Prefer a single human-readable configuration file.

TOML is preferred if a suitable parser is available; JSON is acceptable if it significantly reduces dependencies.

Configuration should cover:

## Server

- Hostname.
- Gateway identifier.
- Storage directory.
- Log level.
- Shutdown timeout.

## SMTP

- Bind address.
- Port.
- Domains.
- Recipient policies.
- Connection limits.
- Message size limits.
- Memory limits.
- TLS certificate paths.
- TLS private key paths.

## HTTP

- Bind address.
- Port.
- External URL.
- Frontend deployment mode.
- Trusted origins.
- Trusted reverse proxies.

## Authentication

- RP ID.
- Expected origins.
- Session expiration.
- Inactivity timeout.
- Authenticator policy.

## Storage

- Maximum disk consumption.
- Minimum free disk space.
- Compression level.
- Temporary-file policy.

## Encryption

- Public age recipients.
- Active key generation.
- Optional offline recovery recipient.

Validate the complete configuration before starting listeners.

Do not silently ignore unknown security-related configuration values.

Do not allow invalid configurations to partially start the application.

---

# 23. Command-line interface

Provide a small administrative CLI.

Suggested commands:

- sealmx serve
- sealmx setup
- sealmx config validate
- sealmx doctor
- sealmx status
- sealmx storage verify
- sealmx storage export
- sealmx auth recovery
- sealmx version

The doctor command should check:

- Configuration.
- Filesystem permissions.
- Available disk space.
- Encryption recipient validity.
- TLS certificate validity.
- Authentication configuration.
- Required runtime capabilities.

Storage verification should inspect ciphertext and archive-file consistency without requiring private keys.

Clearly distinguish structural ciphertext validation from cryptographic verification requiring an identity.

Do not introduce a large administrative framework.

---

# 24. Logging and observability

Use structured logs.

Logs should contain:

- Startup and shutdown events.
- Connection counts.
- SMTP response categories.
- Message acceptance counts.
- Encryption success or failure.
- Storage errors.
- Authentication success or failure.
- Credential-management events.
- Aggregate performance metrics.

Do not log:

- Message bodies.
- Subjects.
- Raw SMTP DATA.
- PRF outputs.
- Private keys.
- Session tokens.
- Authentication challenges and enrollment secrets.
- Full SMTP envelope addresses by default.

Treat IP addresses and other operational metadata as potentially sensitive.

Provide minimal and configurable retention.

Use a health endpoint that does not expose sensitive details publicly.

Do not require a metrics database or monitoring service.

---

# 25. Deployment

Target Linux.

Primary deployment environment:

- Oracle Cloud Always Free.
- ARM64 where supported.
- x86-64 as an alternative.
- Approximately 1 OCPU.
- Approximately 1 GB RAM.
- Persistent disk storage.

Treat the resource budget as a performance target to be measured, not a guarantee.

Support:

1. Native systemd deployment.
2. Rootless Podman-compatible or Docker-compatible OCI deployment where feasible.

The application should run as an unprivileged user.

Grant only the capability required to bind SMTP port 25, or use an appropriate port-mapping arrangement.

Do not run the entire application as root.

Use restrictive filesystem permissions.

Provide a hardened systemd service.

Consider:

- NoNewPrivileges.
- Restricted writable paths.
- Restricted capabilities.
- Private temporary directories.
- Core dump restrictions.
- Appropriate resource limits.

Validate hardening directives rather than blindly enabling incompatible settings.

## Networking

Publicly expose:

- TCP 25 for SMTP.

Expose HTTPS only when required by the selected frontend deployment mode.

For private usage, support Tailscale-only web access.

Do not require outbound SMTP port 25.

Do not require publicly exposed SSH.

Provide DNS documentation covering:

- A records.
- AAAA records when IPv6 is supported.
- MX records.
- Hostname configuration.

## TLS

Support opportunistic STARTTLS for inbound internet SMTP.

Use valid TLS certificates.

Use established certificate-management tools or external certificate provisioning.

Do not implement a custom ACME client.

The public SMTP listener must remain compatible with legitimate senders that cannot negotiate TLS unless the administrator explicitly chooses a stricter policy and accepts the delivery consequences.

Require secure browser contexts for WebAuthn.

---

# 26. Testing strategy

Implement tests continuously.

Do not defer testing until all implementation phases are complete.

Use real interoperability tests rather than mocks alone.

## Unit tests

Cover:

- Configuration validation.
- Recipient validation.
- Envelope serialization.
- Identifier validation.
- Archive creation and extraction.
- Storage paths.
- Limits.
- API contracts.
- Encrypted-state versioning.

## SMTP integration tests

Use established external SMTP clients and, where useful, a real Postfix instance in an isolated container environment.

Test:

- Plain-text mail.
- HTML mail.
- Multipart mail.
- Inline images.
- Large attachments.
- Unicode headers.
- Multiple recipients.
- Null reverse path.
- Dot-stuffed content.
- Repeated SMTP transactions on one connection.
- STARTTLS.
- Rejected domains.
- Invalid recipients.
- Oversized messages.
- Malformed commands.
- Slow connections.
- Attempted relay.

## Cryptographic interoperability tests

Verify both directions between the application and the official age implementation.

Test:

- Multiple recipients.
- Wrong identities.
- Corrupted headers.
- Modified ciphertext.
- Truncated ciphertext.
- Empty messages.
- Maximum-sized messages.
- Malformed archives.
- Decompression bombs.

Verify actual final-chunk authentication before accepting decrypted content as complete.

## Durability and fault-injection tests

Inject failures:

- During SMTP DATA.
- During archive construction.
- During compression.
- During encryption.
- During temporary-file writing.
- Before file synchronization.
- Before atomic rename.
- After atomic rename.
- Before directory synchronization.
- Immediately before SMTP acknowledgement.
- Immediately after SMTP acknowledgement.
- During server shutdown.
- During disk-full conditions.

Terminate the process abruptly at controlled stages.

Restart and inspect persistent storage.

Prove the primary invariant:

Every successfully acknowledged SMTP message has a durably committed encrypted representation, subject to the underlying storage system's durability guarantees.

Allow safe duplicate delivery after ambiguous SMTP acknowledgement failures.

## WebAuthn tests

Test:

- Successful enrollment.
- Successful authentication.
- Successful PRF unlocking.
- Unsupported PRF.
- Wrong origin.
- Wrong RP ID.
- Expired challenge.
- Reused challenge.
- Invalid signature.
- Invalid credential.
- Missing user verification.
- Multiple credentials.
- Credential removal.
- Recovery.
- Session expiration.
- CSRF attempts.
- Unauthorized initial enrollment.

Verify that private identity and PRF outputs never appear in captured network requests.

## Browser security tests

Use malicious email fixtures containing:

- Script tags.
- Inline event handlers.
- JavaScript URLs.
- SVG active content.
- Tracking images.
- External fonts.
- CSS network requests.
- Embedded forms.
- Malicious attachment filenames.
- Excessively nested MIME content.

Verify that rendering does not execute attacker-controlled scripts or initiate unauthorized network requests.

## Plaintext persistence tests

Use distinctive synthetic secret markers inside test emails.

After ingestion, search:

- Persistent storage.
- Temporary directories.
- Application logs.
- Container writable layers.
- Crash artifacts.

The markers must not appear in plaintext persistent storage.

Perform equivalent browser storage checks.

Document the limitations of these tests: they cannot prove the absence of all plaintext remnants in operating-system memory, hardware, or unmanaged browser internals.

## Performance tests

Measure:

- Idle RAM.
- Peak RAM.
- Native executable size.
- Frontend asset size.
- SMTP throughput.
- Encryption throughput.
- Compression throughput.
- Concurrent connection handling.
- Large mailbox synchronization.
- Browser decryption time.
- Search indexing time.
- Startup time.

Test against the intended 1 GB deployment environment.

Use measurements rather than invented performance claims.

---

# 27. Project orchestration

Act as the primary implementation orchestrator.

Maintain these project documents:

- AGENTS.md
- README.md
- docs/SPECIFICATION.md
- docs/ARCHITECTURE.md
- docs/THREAT-MODEL.md
- docs/FEASIBILITY.md
- docs/SECURITY.md
- docs/DEPLOYMENT.md
- docs/RECOVERY.md
- docs/TESTING.md
- docs/IMPLEMENTATION-STATUS.md
- docs/adr/

These files are the persistent project context.

Do not depend on conversational memory alone.

## Working methodology

For each milestone:

1. Inspect the current repository.
2. Review specification and existing decisions.
3. Identify the smallest coherent implementation increment.
4. Define its acceptance criteria.
5. Implement relevant tests.
6. Implement functionality.
7. Run tests and static checks.
8. Fix regressions.
9. Review security implications.
10. Update documentation and implementation status.
11. Create a coherent Git commit when repository permissions permit.

Do not move forward while a critical invariant remains unverified.

Avoid broad unrelated refactoring.

Do not overwrite existing