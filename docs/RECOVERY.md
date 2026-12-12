# Recovery boundaries

See [the deployed pilot](PILOT.md) for the current mail.example.test implementation, operating limits and verification. The original feasibility notes below describe the separate probes.

## Original feasibility checkpoint

The tests intentionally discard all recovery material. A failed physical test must be restarted with fresh disposable credentials. Never use the test mailbox to store mail.

For the product, generate a separate offline age identity on a trusted device. Configure only its public recipient for ingress. Test decryption of a sample backup offline before relying on it. Inventory historical recipient generations before rotation. Restore immutable ciphertext and encrypted state from independent backups, preserve uncertain commits and reconcile duplicates before restarting delivery. A replacement security key alone cannot decrypt an old wrap. Recovery tooling and the restore drill are pending.
