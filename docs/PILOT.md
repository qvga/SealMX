# Using the pilot

Follow [deployment](DEPLOYMENT.md) first. Use a current Chrome browser with WebAuthn PRF, Wasm-GC and modern typed-array encoding support. At first use select mailbox.agekey on the trusted HTTPS origin. Register a security key and authenticate again after reload. The file stays local under the published client code.

## Settings → Security keys

1. Unlock with a registered key and open Settings. Choose Add security key, enter a unique label and verify the current key.
2. When prompted, disconnect it and insert the new key. Choose Register new key. Approve both registration and the test authentication. Enter PINs only into the browser security prompt.
3. Check that the key appears in Settings. Lock and unlock using it before relying on it. Repeat for additional keys, up to 16 total.

Rename and Remove also require current-key verification. Labels and timestamps are visible to the server. To remove the current key, first sign in with a different one. Removal ends server access for the removed credential. It cannot revoke a copied identity or old wraps. No message is re-encrypted. See [Recovery](RECOVERY.md).

## Settings → Auto-lock

Open the Security section and choose how long the mailbox stays open without activity: 5, 15 or 30 minutes, or 1, 4 or 8 hours. Choose **Verify auto-lock change** and use the current security key. The setting applies to every device from the next unlock. The mailbox always locks 12 hours after unlock. See [Security](SECURITY.md#auto-lock) before choosing a long period.

## Settings → Incoming mail

Catch-all accepts every supported address at the configured domain. Choose **Approved addresses only** to restrict delivery. Paste one or more names or full addresses, separated by commas or new lines. For example, enter `sales` and `sales+orders` to accept those two addresses. Remove a line to revoke an address. Choose **Verify and save** and verify with the current security key.

The list accepts 1–256 distinct ASCII names, each up to 64 characters. Matching ignores case. Dots and plus aliases are literal. A star is a literal character, never a wildcard. Switching back to catch-all retains the saved list. New SMTP recipient checks use the saved rules immediately. Other recipients receive a permanent rejection. Existing messages and recipients already accepted in a transaction are unaffected.

## Settings → Nostr notifications

Alerts start off. Check **Notify me of new mail**, enter your public `npub` and add up to five public `wss://` inbox relays your NIP-17 client reads, one per line. Choose **Verify Nostr changes** and use your current security key. SealMX generates a dedicated sender on first enable. Check its displayed npub when accepting a message request. To turn alerts off, uncheck the box and verify again. Your sender and relay settings are retained.

Each newly archived message triggers an encrypted DM containing only “New mail arrived at” and the UTC receipt timestamp. Relays can see the recipient public key, server IP and transmission timing. The server stores its separate signing secret, recipient and relay list in the owner-only file `nostr.json`. Protect it in backups. The browser receives only the public sender key.

Delivery is best effort. SealMX skips obsolete queued alerts and cancels outstanding sends on settings changes. Already transmitted events cannot be recalled. A full queue, restart, timeout or relay rejection can drop an alert. There are no retries or relay authentication. Mail acceptance is independent of notification delivery.

## Inbox

Open a message to see its [delivery tags](MESSAGE-TAGS.md). Expand Delivery details to inspect the last SMTP hop, authentication evidence and archive digest. Missing historical checks remain unchecked.

The browser decrypts the latest 50 previews on demand. Load more to extend coverage. Search covers loaded senders, subjects, delivery recipients and the first 250 body characters. Reverse the sort for older mail. Use J and K to navigate, S to toggle a star, / to search, Delete for confirmation and Escape to close. Appearance is stored locally.

Delivery details distinguish SMTP recipients from visible To and Cc. View source displays UTF-8 text. Download .eml preserves the exact original bytes. Unknown and potentially executable attachment extensions receive a .bin suffix. Files saved to disk remain after locking.

Read, starred and trashed bits are encrypted to the mailbox recipient. Refresh to see changes from another device. Stale writes are rejected. Delete moves a message to Trash after confirmation. All mail includes Trash. Restore clears that flag. Trashed files count toward quotas. Delete forever removes the server archive after a separate confirmation and verification with the key used to unlock the mailbox. Backups and snapshots may still contain copies.

Open Trash and choose **Empty Trash** to permanently delete everything in it. The security-key prompt is the only confirmation and covers the whole folder, including messages hidden by a search. Messages moved to or restored from Trash on another device since the last refresh are not deleted: the request is refused and the list refreshes, so you can check it before trying again. If some archives cannot be removed, they stay in Trash and the browser reports how many.
