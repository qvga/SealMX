# Backup and recovery

Keep a secure offline copy of mailbox.agekey and backups of any optional recovery identities. Each unencrypted identity can recover archives encrypted to its public recipient. Store the identities separately from the receiver. Enroll a spare security key and periodically test it.

Back up /var/lib/sealmx/mail, owner.json, delivery.json, lock.json and nostr.json (when present) and mailbox.age together with /etc/sealmx/config. Treat these as sensitive. The nostr.json file includes the dedicated Nostr signing secret and notification settings. Any recipient included when an archive was created can decrypt it. Only the mailbox identity decrypts synchronized state and proves ownership during provisioning.

Verify a downloaded archive on a trusted offline machine. The following lists members without extracting arbitrary paths

```sh
set -o pipefail
age -d -i /offline/mailbox.agekey message.tar.zst.age | zstd -dc | tar -tf -
```

Check the complete pipeline exit status. Expected regular members are message.eml and envelope.json. Use an isolated directory and a trusted reader for further inspection.

If a credential is lost, unlock with a spare and remove the lost key. If all authenticators are lost but the mailbox identity survives, the administrator can stop the service, preserve the complete state, move owner.json aside securely, restart and repeat first-use provisioning. Restrict HTTP access during the reset. This resets all credentials. Preserve mail, mailbox.age, delivery.json, lock.json and nostr.json. If delivery.json is absent, the receiver defaults to catch-all for compatibility with older installations. Confirm the delivery mode before reopening SMTP. Recovery-only access cannot reconstruct a lost mailbox identity. No automated rotation or full disaster-recovery drill has been completed.
