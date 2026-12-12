# Threat model before implementation

One owner receives untrusted mail. Protect message content, SMTP envelope, local index, mailbox identity, recovery material and session authority. The receiver necessarily sees plaintext in memory. An active host compromise can observe future deliveries, substitute recipients, delete records or serve a modified client. A passive copy of a correctly encrypted archive should reveal sizes, timing and file counts only. Protect configuration, backups and logs separately.

* Remote senders control bytes, envelope, timing and concurrency. Bound commands, recipients, DATA, TLS handshakes, memory and storage. Reject relay and unrecognized addresses. Treat MIME, HTML, archives and attachment names as hostile even after authenticated decryption.
* Disk loss and crash recovery require a single immutable file per transaction. A lost final reply can cause duplicates. Never acknowledge uncertain durability. Keep a published but uncertain file for reconciliation.
* Anyone with the public recipient can forge an encrypted archive. Age authentication detects corruption and does not establish sender provenance, completeness or freshness. Plan rollback detection separately.
* A stolen cookie grants only session authority. Each local unlock must verify its recipient. A malicious script, browser extension or unlocked device can steal plaintext and PRF outputs. Isolated, pinned frontend distribution reduces dependence on a live server. Exclude remote content and scripts.
* Revocation blocks future access through the server. Copies of old wraps and archives survive. Compromised identities require rotation. Loss of all identities and recovery material is permanent.

No probe establishes protection against swap, core dumps, compromised browsers, malicious administrators or physical disk failure.
